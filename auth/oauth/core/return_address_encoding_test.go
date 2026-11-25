// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signInScope is a request scope exposing an auth.Service whose SignIn succeeds
// without writing.
type signInScope struct{ authOptionsScope }

func (s signInScope) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[auth.Service]() {
		return auth.Service(silentSignInService{})
	}
	return s.authOptionsScope.GetService(t)
}

func (s signInScope) IsService(t reflect.Type) bool { return s.GetService(t) != nil }

// silentSignInService implements only SignIn.
type silentSignInService struct{ auth.Service }

func (silentSignInService) SignIn(*http.Request, http.ResponseWriter, string, *claims.ClaimsPrincipal, *auth.Properties) error {
	return nil
}

// newReturnAddressHandler builds and initializes a real oauth Handler on
// request whose state unprotects to props. Each configure function may set up
// the events.
func newReturnAddressHandler(t *testing.T, props *auth.Properties, request *http.Request, configure ...func(*oauthcore.Events[*oauthcore.Options])) (*oauthcore.Handler[*oauthcore.Options], *httptest.ResponseRecorder) {
	t.Helper()

	opts := oauthcore.NewOptions()
	opts.SetClientId("client-id")
	opts.SetClientSecret("secret")
	opts.SetAuthorizationEndpoint("https://idp.example.com/authorize")
	opts.SetTokenEndpoint("https://idp.example.com/token")
	opts.SetCallbackPath("/signin-oauth")
	opts.SetSignInScheme("cookies")
	opts.SetStateDataFormat(fixedStateFormat{props: props})
	events := oauthcore.NewEvents[*oauthcore.Options]()
	for _, c := range configure {
		c(events)
	}
	opts.SetEvents(events)
	opts.SetBackchannel(&http.Client{Transport: tokenEndpointTransport(`{"access_token":"at"}`)})
	require.NoError(t, opts.Validate())

	h := oauthcore.NewHandler[*oauthcore.Options](
		&staticCoreOptionsMonitor{opts: opts},
		slog.New(slog.DiscardHandler),
		fixedCoreClock{at: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)},
	)
	h.Override(h)

	response := httptest.NewRecorder()
	require.NoError(t, h.Initialize(request, response, &auth.Scheme{Name: "oauth", HandlerType: "OAuthHandler"}))
	return h, response
}

// TestOAuthDefaultReturnAddressUsesEncodedPath covers the default return
// address a challenge stores in the properties (DW-572): the escaped request
// path without a feature, the feature's values as they are with one.
func TestOAuthDefaultReturnAddressUsesEncodedPath(t *testing.T) {
	t.Parallel()

	type featureValues struct{ pathBase, path string }
	blank := " "
	custom := "/custom"

	cases := map[string]struct {
		target      string   // request target as sent by the browser
		url         *url.URL // replaces the request URL when set
		feature     *featureValues
		redirectUri *string
		want        string
	}{
		"plain":                       {target: "/plain", want: "/plain"},
		"root":                        {target: "/", want: "/"},
		"question mark":               {target: "/a%3Fb", want: "/a%3Fb"},
		"percent":                     {target: "/a%25b", want: "/a%25b"},
		"hash":                        {target: "/a%23b", want: "/a%23b"},
		"space":                       {target: "/a%20b", want: "/a%20b"},
		"non-ASCII":                   {target: "/%E5%9B%9E", want: "/%E5%9B%9E"},
		"lowercase hex":               {target: "/%e5%9b%9e", want: "/%e5%9b%9e"},
		"encoded slash":               {target: "/a%2Fb", want: "/a%2Fb"},
		"backslash":                   {target: "/%5Cevil.example", want: "/%5Cevil.example"},
		"unencoded non-ASCII Path":    {url: &url.URL{Path: "/回"}, want: "/%E5%9B%9E"},
		"unencoded space Path":        {url: &url.URL{Path: "/a b"}, want: "/a%20b"},
		"query":                       {target: "/a%3Fb?x=%3F", want: "/a%3Fb?x=%3F"},
		"blank RedirectUri":           {target: "/a%3Fb", redirectUri: &blank, want: "/a%3Fb"},
		"RedirectUri set":             {target: "/a%3Fb?x=1", redirectUri: &custom, want: "/custom"},
		"feature encoded":             {target: "/other%3F", feature: &featureValues{"/app", "/a%3Fb"}, want: "/app/a%3Fb"},
		"feature plain":               {target: "/other", feature: &featureValues{"/app", "/plain"}, want: "/app/plain"},
		"feature percent":             {target: "/other", feature: &featureValues{"/app", "/a%25b"}, want: "/app/a%25b"},
		"feature hash":                {target: "/other", feature: &featureValues{"/app", "/a%23b"}, want: "/app/a%23b"},
		"feature space":               {target: "/other", feature: &featureValues{"/app", "/a%20b"}, want: "/app/a%20b"},
		"feature non-ASCII":           {target: "/other", feature: &featureValues{"/app", "/%E5%9B%9E"}, want: "/app/%E5%9B%9E"},
		"feature backslash":           {target: "/other", feature: &featureValues{"/app", "/%5Cevil.example"}, want: "/app/%5Cevil.example"},
		"feature unencoded":           {target: "/other%3F", feature: &featureValues{"/app", "/a b?回"}, want: "/app/a b?回"},
		"feature without path base":   {target: "/other", feature: &featureValues{"", "/a%3Fb"}, want: "/a%3Fb"},
		"feature empty path":          {target: "/a%3Fb", feature: &featureValues{"/app", ""}, want: "/app"},
		"feature empty":               {target: "/a%3Fb", feature: &featureValues{}, want: ""},
		"feature and query":           {target: "/other?x=%3F", feature: &featureValues{"/app", "/a%3Fb"}, want: "/app/a%3Fb?x=%3F"},
		"feature and RedirectUri set": {target: "/other", feature: &featureValues{"/app", "/a"}, redirectUri: &custom, want: "/custom"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodGet, "https://example.com"+tc.target, nil)
			if tc.url != nil {
				request.URL = tc.url
			}
			if tc.feature != nil {
				feature := authcore.NewFeature()
				feature.SetOriginalPathBase(tc.feature.pathBase)
				feature.SetOriginalPath(tc.feature.path)
				request = request.WithContext(authcore.ContextWithFeature(request.Context(), feature))
			}
			props := auth.NewProperties()
			if tc.redirectUri != nil {
				props.SetRedirectUri(tc.redirectUri)
			}

			h, _ := newReturnAddressHandler(t, props, request)
			require.NoError(t, h.HandleChallenge(props))

			require.NotNil(t, props.RedirectUri())
			assert.Equal(t, tc.want, *props.RedirectUri())
		})
	}
}

// TestOAuthOriginalPathStaysDecoded checks that the exported OriginalPath still
// returns the decoded path without a feature (DW-572).
func TestOAuthOriginalPathStaysDecoded(t *testing.T) {
	t.Parallel()

	h, _ := newReturnAddressHandler(t, auth.NewProperties(), httptest.NewRequest(http.MethodGet, "https://example.com/a%3Fb", nil))
	assert.Equal(t, "/a?b", h.OriginalPath())
}

// TestOAuthLoginReturnsToEncodedPath drives a challenge and its callback
// through to the redirect after login (DW-572).
func TestOAuthLoginReturnsToEncodedPath(t *testing.T) {
	t.Parallel()

	props := auth.NewProperties()
	challenge, challengeResponse := newReturnAddressHandler(t, props, httptest.NewRequest(http.MethodGet, "https://example.com/a%3Fb?x=1", nil))
	require.NoError(t, challenge.HandleChallenge(props))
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

	assert.Equal(t, http.StatusFound, response.Code)
	assert.Equal(t, "/a%3Fb?x=1", response.Header().Get("Location"))
}
