// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/test/common"
)

// setCookiePath returns the raw Path attribute of the single Set-Cookie header
// on the recorder, without going through a cookie parser.
func setCookiePath(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	headers := rec.Header().Values("Set-Cookie")
	if len(headers) != 1 {
		t.Fatalf("expected exactly one Set-Cookie header, got %q", headers)
	}
	parts := strings.Split(headers[0], "; ")
	i := slices.IndexFunc(parts, func(p string) bool { return strings.HasPrefix(p, "Path=") })
	if i < 0 {
		t.Fatalf("Set-Cookie %q has no Path attribute", headers[0])
	}
	return strings.TrimPrefix(parts[i], "Path=")
}

// TestCorrelationCookiePathIsEscaped checks that the correlation cookie is
// written and deleted with the CallbackPath encoded by url.URL.EscapedPath,
// while the path base and an explicit cookie Path stay as they are and the
// stored value and the callback comparison keep using the decoded path (DW-549).
// The encoded path is the one browsers request, except that they leave
// ! ' ( ) * [ ] | as they are.
func TestCorrelationCookiePathIsEscaped(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		callbackPath string
		pathBase     string
		cookiePath   string // explicit correlation cookie Path, if not empty
		escaped      string // the CallbackPath as EscapedPath encodes it
	}{
		"google default":                     {callbackPath: "/signin-google", escaped: "/signin-google"},
		"facebook default":                   {callbackPath: "/signin-facebook", escaped: "/signin-facebook"},
		"space":                              {callbackPath: "/a b", escaped: "/a%20b"},
		"non-ASCII":                          {callbackPath: "/signin-回调", escaped: "/signin-%E5%9B%9E%E8%B0%83"},
		"path base":                          {callbackPath: "/cb", pathBase: "/app", escaped: "/cb"},
		"path base with space":               {callbackPath: "/a b", pathBase: "/app", escaped: "/a%20b"},
		"encoded path base":                  {callbackPath: "/a b", pathBase: "/my%20app", escaped: "/a%20b"},
		"explicit cookie path":               {callbackPath: "/a b", pathBase: "/app", cookiePath: "/x%20y", escaped: "/a%20b"},
		"nested path":                        {callbackPath: "/auth/cb", escaped: "/auth/cb"},
		"unencoded punctuation":              {callbackPath: "/a,b$&+:=@", escaped: "/a,b$&+:=@"},
		"punctuation browsers do not encode": {callbackPath: "/cb!'()*[]|", escaped: "/cb%21%27%28%29%2A%5B%5D%7C"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			newHandler := func(target string) (*RemoteHandler[*RemoteOptions], *httptest.ResponseRecorder) {
				req := httptest.NewRequest(http.MethodGet, "http://example.com"+target, nil)
				feature := NewFeature()
				feature.SetOriginalPathBase(tc.pathBase)
				req = req.WithContext(ContextWithFeature(req.Context(), feature))
				rec := httptest.NewRecorder()
				h := newCorrelationTestHandler(common.NewMockSystemClock(), req, rec)
				h.Options.SetCallbackPath(tc.callbackPath)
				if tc.cookiePath != "" {
					h.Options.CorrelationCookie().SetPath(tc.cookiePath)
				}
				return h, rec
			}
			wantPath := tc.pathBase + tc.escaped
			if tc.cookiePath != "" {
				wantPath = tc.cookiePath
			}

			genHandler, genRec := newHandler("/challenge")
			if err := genHandler.Options.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
			props := auth.NewProperties()
			if err := genHandler.GenerateCorrelationId(props); err != nil {
				t.Fatalf("GenerateCorrelationId returned error: %v", err)
			}
			if got := setCookiePath(t, genRec); got != wantPath {
				t.Fatalf("written cookie: expected Path %q, got %q", wantPath, got)
			}
			if got := genHandler.Options.CallbackPath(); got != tc.callbackPath {
				t.Fatalf("stored CallbackPath changed from %q to %q", tc.callbackPath, got)
			}

			// The handler sees the request below the path base.
			valHandler, valRec := newHandler(tc.escaped)
			if !valHandler.ShouldHandleRequest() {
				t.Fatalf("expected the request for %q to be handled", tc.escaped)
			}
			valHandler.Request().AddCookie(correlationCookie(t, genRec))
			valid, err := valHandler.ValidateCorrelationId(props)
			if err != nil {
				t.Fatalf("ValidateCorrelationId returned error: %v", err)
			}
			if !valid {
				t.Fatal("expected correlation validation to succeed")
			}
			if got := setCookiePath(t, valRec); got != wantPath {
				t.Fatalf("deleted cookie: expected Path %q, got %q", wantPath, got)
			}
			if got := valHandler.Options.CallbackPath(); got != tc.callbackPath {
				t.Fatalf("stored CallbackPath changed from %q to %q", tc.callbackPath, got)
			}
		})
	}
}
