// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuthRedirectUriEncodesCallbackPath drives a challenge and the code
// exchange of its callback through a real oauth Handler: the authorization and
// the token request carry the same redirect_uri, a valid URI with the
// CallbackPath encoded as in the correlation cookie Path (DW-563).
func TestOAuthRedirectUriEncodesCallbackPath(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		callbackPath string
		pathBase     string
		escaped      string
		notRFC3986   bool // holds characters RFC 3986 does not allow in a path
	}{
		"google default":       {callbackPath: "/signin-google", escaped: "/signin-google"},
		"facebook default":     {callbackPath: "/signin-facebook", escaped: "/signin-facebook"},
		"space":                {callbackPath: "/a b", escaped: "/a%20b"},
		"non-ASCII":            {callbackPath: "/signin-回调", escaped: "/signin-%E5%9B%9E%E8%B0%83"},
		"path base":            {callbackPath: "/a b", pathBase: "/app", escaped: "/a%20b"},
		"encode set":           {callbackPath: "/a\"<>^`{}b", escaped: "/a%22%3C%3E%5E%60%7B%7Db"},
		"unencoded":            {callbackPath: "/cb!'()*", escaped: "/cb!'()*"},
		"brackets and the bar": {callbackPath: "/cb[1]|", escaped: "/cb[1]|", notRFC3986: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var tokenRedirectUris []string
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if err := r.ParseForm(); err != nil {
					return nil, err
				}
				tokenRedirectUris = append(tokenRedirectUris, r.PostForm["redirect_uri"]...)
				return tokenEndpointTransport(`{"access_token":"at"}`).RoundTrip(r)
			})

			// The properties the challenge fills in are those the callback's
			// state unprotects to.
			props := auth.NewProperties()
			events := oauthcore.NewEvents[*oauthcore.Options]()
			events.OnTicketReceived = func(ctx *authevents.TicketReceivedContext[*oauthcore.Options]) error {
				ctx.HandleResponse()
				return nil
			}

			newHandler := func(target string) (*oauthcore.Handler[*oauthcore.Options], *http.Request, *httptest.ResponseRecorder) {
				opts := oauthcore.NewOptions()
				opts.SetClientId("client-id")
				opts.SetClientSecret("secret")
				opts.SetAuthorizationEndpoint("https://idp.example.com/authorize")
				opts.SetTokenEndpoint("https://idp.example.com/token")
				opts.SetCallbackPath(tc.callbackPath)
				opts.SetSignInScheme("cookies")
				opts.SetStateDataFormat(fixedStateFormat{props: props})
				opts.SetEvents(events)
				opts.SetBackchannel(&http.Client{Transport: transport})
				require.NoError(t, opts.Validate())

				h := oauthcore.NewHandler[*oauthcore.Options](
					&staticCoreOptionsMonitor{opts: opts},
					slog.New(slog.DiscardHandler),
					fixedCoreClock{at: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)},
				)
				h.Override(h)

				request := httptest.NewRequest(http.MethodGet, "https://example.com"+target, nil)
				feature := authcore.NewFeature()
				feature.SetOriginalPathBase(tc.pathBase)
				request = request.WithContext(authcore.ContextWithFeature(request.Context(), feature))
				response := httptest.NewRecorder()
				require.NoError(t, h.Initialize(request, response, &auth.Scheme{Name: "oauth", HandlerType: "OAuthHandler"}))
				return h, request, response
			}

			challenge, _, challengeResponse := newHandler("/challenge")
			require.NoError(t, challenge.HandleChallenge(props))
			location, err := url.Parse(challengeResponse.Header().Get("Location"))
			require.NoError(t, err)
			authorizeRedirectUris := location.Query()["redirect_uri"]
			require.Len(t, authorizeRedirectUris, 1)
			cookies := challengeResponse.Result().Cookies()
			require.Len(t, cookies, 1)
			assert.Equal(t, tc.pathBase+tc.escaped, cookies[0].Path)

			// The handler sees the request below the path base.
			callback, callbackRequest, _ := newHandler(tc.escaped + "?code=auth-code&state=state-token")
			callbackRequest.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value})
			handled, err := callback.HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)
			require.Len(t, tokenRedirectUris, 1)

			want := "https://example.com" + tc.pathBase + tc.escaped
			assert.Equal(t, want, authorizeRedirectUris[0], "authorization request")
			assert.Equal(t, want, tokenRedirectUris[0], "token request")
			assert.Equal(t, authorizeRedirectUris[0], tokenRedirectUris[0])

			parsed, err := url.Parse(authorizeRedirectUris[0])
			require.NoError(t, err)
			assert.Equal(t, tc.pathBase+tc.callbackPath, parsed.Path)
			if !tc.notRFC3986 {
				assert.Regexp(t, `^https://example\.com(/([A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-F]{2})*)+$`, authorizeRedirectUris[0])
			}
		})
	}
}
