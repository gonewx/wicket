// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/google"
	claimspkg "github.com/gonewx/wicket/claims"
	cookiespkg "github.com/gonewx/wicket/cookies"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// TestExternalLoginThroughServerConfig goes from the authorization request
// over a login added with AddGoogleLogin to the tokens of the client.
func TestExternalLoginThroughServerConfig(t *testing.T) {
	t.Parallel()
	external := newTicketStore()
	external.cookie = "external"
	inBubble(t, sceneOptions{
		configure: func(root *di.Root) {
			cfg := root.ServerConfig()
			cfg.AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) {
				o.SetClientId("wicket")
				o.SetClientSecret("wicket-secret")
				o.SetBackchannelHttpHandler(identityProvider{})
				// The scene uses HTTP.
				o.CorrelationCookie().SetName(authcore.CorrelationPrefix)
				o.CorrelationCookie().SetSecurePolicy(cookiespkg.CookieSecurePolicySameAsRequest)
				o.CorrelationCookie().SetSameSite(http.SameSiteLaxMode)
			})
			cfg.SetAuthenticationHandlerProvider(wicket.ExternalCookieAuthenticationScheme, func(godi.Provider) auth.Handler {
				return &ticketHandler{store: external}
			})
			require.NoError(t, godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(
				auth.NewScheme(wicket.ExternalCookieAuthenticationScheme, "ticket")))
		},
		client: func(c *storage_models.Client) {
			c.IdentityProviderRestrictions = []string{wicket.GoogleAuthenticationScheme}
		},
	}, func(t *testing.T, s *loginScene) {
		a := require.New(t)
		s.hostPages.HandleFunc("/host/challenge", func(w http.ResponseWriter, r *http.Request) {
			properties := auth.NewProperties()
			target := "/host/external?" + r.URL.RawQuery
			properties.SetRedirectUri(&target)
			a.NoError(godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context())).Challenge(r, w, wicket.GoogleAuthenticationScheme, properties))
		})
		s.hostPages.HandleFunc("/host/external", func(w http.ResponseWriter, r *http.Request) {
			service := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context()))
			result, err := service.Authenticate(r, w, wicket.ExternalCookieAuthenticationScheme)
			a.NoError(err)
			a.NotNil(result.Principal)
			a.Equal("upstream-user", result.Principal.FindFirst(claimspkg.NameIdentifier).Value)
			a.NoError(service.SignIn(r, w, wicket.DefaultCookieAuthenticationScheme,
				ticketOf("alice", time.Now().Unix(), wicket.GoogleAuthenticationScheme), auth.NewProperties()))
			http.Redirect(w, r, r.URL.Query().Get("returnUrl"), http.StatusFound)
		})

		entered := s.startAtLogin(loginParameters(promptParameter, "login"))
		challenge := s.get("/host/challenge?" + url.Values{"returnUrl": {entered.returnUrl}}.Encode())
		// Browsers refuse SameSite=None without Secure, the cookie jar does not.
		a.Len(challenge.Cookies(), 1)
		cookie := challenge.Cookies()[0]
		a.False(cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure, cookie.String())
		a.Equal(http.SameSiteLaxMode, cookie.SameSite)
		upstream := locationOf(t, challenge)
		callback := s.get("/signin-google?" + url.Values{"code": {"upstream-code"}, "state": {stateOf(upstream)}}.Encode())
		location := locationOf(t, callback)
		a.Equal("/host/external", location.Path)
		a.Zero(s.tickets.count())

		answered := s.open(locationOf(t, s.get(location.String())).String())
		s.requireCode(answered)
		a.Equal("alice", s.redeem(answered.code)["sub"])
	})
}
