// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/google"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// identityProvider is an identity provider that knows one user. It runs in
// the process of the test.
type identityProvider struct{}

func (identityProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Type", "application/json")
	answer := map[string]any{"id": "upstream-user", "name": "Upstream User"}
	if strings.HasSuffix(r.URL.Path, "/token") {
		body, _ := io.ReadAll(r.Body)
		if form, _ := url.ParseQuery(string(body)); form.Get("code") != "upstream-code" {
			recorder.WriteHeader(http.StatusBadRequest)
		}
		answer = map[string]any{"access_token": "upstream-token", "token_type": "Bearer"}
	}
	_ = json.NewEncoder(recorder).Encode(answer)
	response := recorder.Result()
	response.Request = r
	return response, nil
}

type fixedGoogleOptions struct{ options *google.Options }

func (m fixedGoogleOptions) CurrentValue() (*google.Options, error) { return m.options, nil }
func (m fixedGoogleOptions) Get(string) (*google.Options, error)    { return m.options, nil }

// TestExternalLoginWithoutLocalUser drives a real external login handler from
// the challenge to its callback.
func TestExternalLoginWithoutLocalUser(t *testing.T) {
	t.Parallel()
	for _, separate := range []bool{false, true} {
		name := "handler signs in directly"
		if separate {
			name = "handler with a scheme of its own"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			external := newTicketStore()
			external.cookie = "external"
			configure := func(root *di.Root) {
				a := require.New(t)
				cfg := root.ServerConfig()
				cfg.SetExternalFailurePath("/external-failure")
				options := google.NewOptions()
				options.SetClientId("wicket")
				options.SetClientSecret("wicket-secret")
				options.SetBackchannelHttpHandler(identityProvider{})
				if separate {
					options.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
				}
				a.NoError(godi.GetRequired[optspkg.PostConfigureOptions[*google.Options]](root).PostConfigure(wicket.GoogleAuthenticationScheme, options))
				cfg.SetAuthenticationHandlerProvider(wicket.GoogleAuthenticationScheme, func(p godi.Provider) auth.Handler {
					return google.NewHandler(fixedGoogleOptions{options}, cfg.Logger(), godi.GetRequired[services.SystemClock](p))
				})
				cfg.SetAuthenticationHandlerProvider(wicket.ExternalCookieAuthenticationScheme, func(godi.Provider) auth.Handler {
					return &ticketHandler{store: external}
				})
				registry := godi.GetRequired[*authcore.SchemeProvider](root)
				a.NoError(registry.AddScheme(auth.NewRequestHandlerScheme(wicket.GoogleAuthenticationScheme, "google")))
				a.NoError(registry.AddScheme(auth.NewScheme(wicket.ExternalCookieAuthenticationScheme, "ticket")))
			}
			inBubble(t, sceneOptions{
				configure: configure,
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
				// The page a host has to have: it maps the external identity
				// to a user and signs that user in.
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
				upstream, err := challenge.Location()
				a.NoError(err)
				callback := s.get("/signin-google?" + url.Values{"code": {"upstream-code"}, "state": {upstream.Query().Get("state")}}.Encode())
				location, err := callback.Location()
				a.NoError(err, "status %d", callback.StatusCode)

				if !separate {
					a.True(strings.HasPrefix(location.Path, "/external-failure"), location.String())
					for _, cookie := range callback.Cookies() {
						a.NotEqual("login", cookie.Name)
					}
					a.Zero(s.tickets.count())
					// Nobody is logged in.
					s.requireLoginRequired(s.start(loginParameters(promptParameter, "none")))
					return
				}
				a.Equal("/host/external", location.Path)
				a.Zero(s.tickets.count())
				mapped, err := s.get(location.String()).Location()
				a.NoError(err)
				answered := s.open(mapped.String())
				s.requireCode(answered)
				a.Equal("alice", s.redeem(answered.code)["sub"])
			})
		})
	}
}
