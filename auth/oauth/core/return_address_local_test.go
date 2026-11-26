// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/hosting"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuthDefaultReturnAddressIsLocal drives a challenge and its callback
// through to the redirect after login: a default return address that is
// neither empty nor local is replaced by "/" (DW-577), and so is one with a raw
// backslash in its path (DW-580). A RedirectUri set by the caller is stored as
// it is, and the redirect encodes the raw backslashes in the path of a local
// one (DW-582) or of a relative reference without a scheme and authority, which
// http.Redirect resolves against the callback path and cleans (DW-583). A
// non-local one url.Parse rejects, such as "//\other.example", has its raw
// backslashes before the first "?" encoded too (DW-588).
func TestOAuthDefaultReturnAddressIsLocal(t *testing.T) {
	t.Parallel()

	type featureValues struct{ pathBase, path string }
	external := "//other.example/x"
	externalBackslash := `/./\other.example/x`
	backslashAndQuery := `/./\other.example/x?y=\z`
	queryBackslash := `/a?x=\y`
	queryBackslashQuestion := `/a?x=\y?z`
	innerBackslash := `/a\b`
	tildeBackslash := `~/../\other.example`
	fragmentBackslash := `/#/../\other.example`
	encodedBackslash := "/a%5Cb"
	absoluteBackslash := `https://other.example/a\b`
	doubleSlashBackslash := `//other.example/a\b`
	slashBackslash := `/\other.example/x`
	dotRelative := `./\other.example`
	segmentRelative := `x/../\other.example`
	leadingSpace := ` /../../\other.example`
	fragmentFirst := `#/../\other.example`
	relativeAndQuery := `./\other.example?y=\z`
	emptyAuthority := `///\other.example`
	emptyUserAuthority := `//u@/../\other.example`
	doubleBackslash := `\\other.example`
	slashDoubleBackslash := `//\other.example`
	empty, blank := "", "  "

	cases := map[string]struct {
		target       string // request target as sent by the browser
		feature      *featureValues
		redirectUri  *string
		want         string // return address stored by the challenge
		wantLocation string // Location after login, want when empty
	}{
		"double slash":                   {target: "//evil.example/x", want: "/"},
		"double slash and query":         {target: "//evil.example/x?a=1", want: "/"},
		"feature double slash":           {target: "/other", feature: &featureValues{"", "//evil.example/x"}, want: "/"},
		"feature double slash and query": {target: "/other?a=1", feature: &featureValues{"", "//evil.example/x"}, want: "/"},
		"feature slash backslash":        {target: "/other", feature: &featureValues{"", `/\evil.example/x`}, want: "/"},
		// http.Redirect collapses the slashes of a same-origin path.
		"feature double slash after base": {target: "/other", feature: &featureValues{"/app", "//evil.example/x"}, want: "/app//evil.example/x", wantLocation: "/app/evil.example/x"},
		"feature non-local base":          {target: "/other", feature: &featureValues{"//evil.example", "/x"}, want: "/"},
		"feature absolute URL":            {target: "/other", feature: &featureValues{"", "https://evil.example/x"}, want: "/"},
		"feature without leading slash":   {target: "/other", feature: &featureValues{"", "plain"}, want: "/"},
		"feature control character":       {target: "/other", feature: &featureValues{"", "/\t/evil.example/x"}, want: "/"},
		// http.Redirect removes dot segments, which would leave "/\evil.example".
		"feature dot segment backslash":            {target: "/other", feature: &featureValues{"", `/./\evil.example/x`}, want: "/"},
		"feature dot segment backslash and query":  {target: "/other?a=1", feature: &featureValues{"", `/./\evil.example/x`}, want: "/"},
		"feature dot segment backslash after base": {target: "/other", feature: &featureValues{"/app", `/../\evil.example`}, want: "/"},
		"feature dot segment backslash in base":    {target: "/other", feature: &featureValues{`/./\evil.example`, "/x"}, want: "/"},
		"feature inner backslash":                  {target: "/other", feature: &featureValues{"", `/a\b`}, want: "/"},
		"feature backslash after dot base":         {target: "/other", feature: &featureValues{"/.", `/\evil.example`}, want: "/"},
		"feature path with query and backslash":    {target: "/other", feature: &featureValues{"", `/a?x=\y`}, want: `/a?x=\y`},
		// Without a feature the path is escaped.
		"dot segment backslash":          {target: `/./\evil.example/x`, want: "/./%5Cevil.example/x", wantLocation: "/%5Cevil.example/x"},
		"backslash in query":             {target: `/a?x=\y`, want: `/a?x=\y`},
		"feature and backslash in query": {target: `/other?x=\y`, feature: &featureValues{"/app", "/plain"}, want: `/app/plain?x=\y`},
		"encoded backslash":              {target: "/a%5Cb", want: "/a%5Cb"},
		"feature encoded backslash":      {target: "/other", feature: &featureValues{"", "/a%5Cb"}, want: "/a%5Cb"},
		// An empty ReturnUri is redirected to "/" by RemoteHandler.
		"feature empty":           {target: "/other", feature: &featureValues{}, want: "", wantLocation: "/"},
		"feature empty and query": {target: "/other?x=1", feature: &featureValues{}, want: "/"},
		"plain path and query":    {target: "/a%3Fb?x=1", want: "/a%3Fb?x=1"},
		"URL in query":            {target: "/a?next=https://other.example//x", want: "/a?next=https://other.example//x"},
		"feature base and path":   {target: "/other?x=1", feature: &featureValues{"/app", "/plain"}, want: "/app/plain?x=1"},
		"feature base is slash":   {target: "/other?x=1", feature: &featureValues{"/", "/plain"}, want: "/"},
		"empty RedirectUri":       {target: "//evil.example/x", redirectUri: &empty, want: "/"},
		"blank RedirectUri":       {target: "//evil.example/x", redirectUri: &blank, want: "/"},
		"RedirectUri set":         {target: "/other", redirectUri: &external, want: external},
		"RedirectUri set, backslash": {
			target: "/other", redirectUri: &externalBackslash, want: externalBackslash, wantLocation: "/%5Cother.example/x",
		},
		"RedirectUri set, backslash in path and query": {
			target: "/other", redirectUri: &backslashAndQuery, want: backslashAndQuery, wantLocation: `/%5Cother.example/x?y=\z`,
		},
		"RedirectUri set, backslash in query": {target: "/other", redirectUri: &queryBackslash, want: queryBackslash},
		"RedirectUri set, backslash before second question mark": {
			target: "/other", redirectUri: &queryBackslashQuestion, want: queryBackslashQuestion,
		},
		"RedirectUri set, inner backslash": {
			target: "/other", redirectUri: &innerBackslash, want: innerBackslash, wantLocation: "/a%5Cb",
		},
		// Relative to the callback path, /signin-oauth.
		"RedirectUri set, backslash after tilde": {
			target: "/other", redirectUri: &tildeBackslash, want: tildeBackslash, wantLocation: "/%5Cother.example",
		},
		// http.Redirect cleans a fragment as part of the path.
		"RedirectUri set, backslash in fragment": {
			target: "/other", redirectUri: &fragmentBackslash, want: fragmentBackslash, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, encoded backslash": {target: "/other", redirectUri: &encodedBackslash, want: encodedBackslash},
		// Relative references without a scheme and authority are resolved
		// against /signin-oauth and cleaned by http.Redirect (DW-583).
		"RedirectUri set, dot relative backslash": {
			target: "/other", redirectUri: &dotRelative, want: dotRelative, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, segment relative backslash": {
			target: "/other", redirectUri: &segmentRelative, want: segmentRelative, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, leading space backslash": {
			target: "/other", redirectUri: &leadingSpace, want: leadingSpace, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, fragment first backslash": {
			target: "/other", redirectUri: &fragmentFirst, want: fragmentFirst, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, relative backslash and query": {
			target: "/other", redirectUri: &relativeAndQuery, want: relativeAndQuery, wantLocation: `/%5Cother.example?y=\z`,
		},
		"RedirectUri set, empty authority backslash": {
			target: "/other", redirectUri: &emptyAuthority, want: emptyAuthority, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, empty host with userinfo backslash": {
			target: "/other", redirectUri: &emptyUserAuthority, want: emptyUserAuthority, wantLocation: "/%5Cother.example",
		},
		"RedirectUri set, double backslash": {
			target: "/other", redirectUri: &doubleBackslash, want: doubleBackslash, wantLocation: "/%5C%5Cother.example",
		},
		"RedirectUri set, slash backslash": {
			target: "/other", redirectUri: &slashBackslash, want: slashBackslash, wantLocation: "/%5Cother.example/x",
		},
		// Addresses with a scheme or a non-empty authority are the caller's
		// choice: http.Redirect sends them without cleaning.
		"RedirectUri set, absolute URL with backslash": {target: "/other", redirectUri: &absoluteBackslash, want: absoluteBackslash},
		"RedirectUri set, double slash with backslash": {target: "/other", redirectUri: &doubleSlashBackslash, want: doubleSlashBackslash},
		// A value url.Parse rejects that starts with "/" or "\" has its raw
		// backslashes before the first "?" encoded (DW-588).
		"RedirectUri set, slash double backslash": {
			target: "/other", redirectUri: &slashDoubleBackslash, want: slashDoubleBackslash, wantLocation: "//%5Cother.example",
		},
		"RedirectUri set, double slash path": {
			target: "//evil.example/x", redirectUri: &external, want: external,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			challengeRequest := httptest.NewRequest(http.MethodGet, "https://example.com"+tc.target, nil)
			if tc.feature != nil {
				feature := authcore.NewFeature()
				feature.SetOriginalPathBase(tc.feature.pathBase)
				feature.SetOriginalPath(tc.feature.path)
				challengeRequest = challengeRequest.WithContext(authcore.ContextWithFeature(challengeRequest.Context(), feature))
			}
			props := auth.NewProperties()
			if tc.redirectUri != nil {
				props.SetRedirectUri(tc.redirectUri)
			}
			challenge, challengeResponse := newReturnAddressHandler(t, props, challengeRequest)
			require.NoError(t, challenge.HandleChallenge(props))
			require.NotNil(t, props.RedirectUri())
			assert.Equal(t, tc.want, *props.RedirectUri())
			cookies := challengeResponse.Result().Cookies()
			require.Len(t, cookies, 1)

			request := httptest.NewRequest(http.MethodGet, "https://example.com/signin-oauth?code=auth-code&state=state-token", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), signInScope{
				authOptionsScope{opts: fixedAuthOptions{value: auth.NewOptions()}},
			}))
			request.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value})
			callback, response := newReturnAddressHandler(t, props, request)
			handled, err := callback.HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)

			wantLocation := tc.wantLocation
			if wantLocation == "" {
				wantLocation = tc.want
			}
			assert.Equal(t, http.StatusFound, response.Code)
			assert.Equal(t, wantLocation, response.Header().Get("Location"))
		})
	}
}

// TestOAuthTicketReceivedReturnAddressBackslash checks that the redirect after
// login also encodes the raw backslashes in the path of a local ReturnUri set
// by the TicketReceived event (DW-582), and of a relative one without a scheme
// and authority (DW-583). For a ReturnUri url.Parse rejects that starts with
// "/" or "\", it also encodes the ASCII control bytes before the first "?",
// which browsers would strip from the Location (DW-588), and the same holds when
// that "/" or "\" follows leading C0 control bytes or spaces, which are encoded
// too (DW-589).
func TestOAuthTicketReceivedReturnAddressBackslash(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ returnUri, wantLocation string }{
		"local":             {returnUri: `/./\other.example/x`, wantLocation: "/%5Cother.example/x"},
		"relative":          {returnUri: `x/../\other.example`, wantLocation: "/%5Cother.example"},
		"tab backslash":     {returnUri: "/\t\\other.example", wantLocation: "/%09%5Cother.example"},
		"cr backslash":      {returnUri: "/\r\\other.example", wantLocation: "/%0D%5Cother.example"},
		"lf backslash":      {returnUri: "/\n\\other.example", wantLocation: "/%0A%5Cother.example"},
		"tab slash":         {returnUri: "/\t/other.example", wantLocation: "/%09/other.example"},
		"leading backslash": {returnUri: "\\\t\\other.example", wantLocation: "/%5C%09%5Cother.example"},
		"leading tab":       {returnUri: "\t/\\other.example", wantLocation: "/%09/%5Cother.example"},
		"leading space tab": {returnUri: " /\t\\other.example", wantLocation: "/%20/%09%5Cother.example"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			props := auth.NewProperties()
			challenge, challengeResponse := newReturnAddressHandler(t, props, httptest.NewRequest(http.MethodGet, "https://example.com/plain", nil))
			require.NoError(t, challenge.HandleChallenge(props))
			cookies := challengeResponse.Result().Cookies()
			require.Len(t, cookies, 1)

			request := httptest.NewRequest(http.MethodGet, "https://example.com/signin-oauth?code=auth-code&state=state-token", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), signInScope{
				authOptionsScope{opts: fixedAuthOptions{value: auth.NewOptions()}},
			}))
			request.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value})
			callback, response := newReturnAddressHandler(t, props, request, func(events *oauthcore.Events[*oauthcore.Options]) {
				events.OnTicketReceived = func(ctx *authevents.TicketReceivedContext[*oauthcore.Options]) error {
					assert.Equal(t, "/plain", ctx.ReturnUri)
					ctx.ReturnUri = tc.returnUri
					return nil
				}
			})
			handled, err := callback.HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)

			assert.Equal(t, http.StatusFound, response.Code)
			assert.Equal(t, tc.wantLocation, response.Header().Get("Location"))
		})
	}
}
