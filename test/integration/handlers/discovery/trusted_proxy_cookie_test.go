// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/hosting"
	models_messages "github.com/gonewx/wicket/models/messages"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// trustedProxyCookieCases are the deployments every cookie test runs under:
// a trusted loopback proxy forwarding https, the default options, and a
// proxy trusted on a network that does not hold the loopback peer.
var trustedProxyCookieCases = []struct {
	name       string
	configure  func(*integration_common.WicketPipeline)
	wantSecure bool
}{
	{name: "trusted", configure: func(p *integration_common.WicketPipeline) { trustLoopbackProxy(p, "127.0.0.0/8", "::1/128") }, wantSecure: true},
	{name: "default", configure: func(*integration_common.WicketPipeline) {}, wantSecure: false},
	{name: "untrusted peer", configure: func(p *integration_common.WicketPipeline) { trustLoopbackProxy(p, "10.0.0.0/8") }, wantSecure: false},
}

func newConsentCookiePipeline() *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()

	client := storage_models.NewClient()
	client.ClientId = "client"
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesImplicit); err != nil {
		panic(err)
	}
	client.RequireConsent = true
	client.AllowedScopes = []string{"openid", "profile"}
	client.RedirectUris = []string{"https://client/callback"}
	pipeline.Clients = []*storage_models.Client{client}

	user := test.NewTestUser()
	user.SubjectId = "bob"
	user.Username = "bob"
	pipeline.Users = append(pipeline.Users, user)

	pipeline.IdentityScopes = append(pipeline.IdentityScopes,
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	)

	pipeline.Initialize()
	return pipeline
}

// TestTrustedProxyConsentMessageCookieSecure drives the consent page of the
// pipeline, which writes the consent answer as a message cookie, through a
// request a TLS terminating proxy would forward (X-Forwarded-Proto: https)
// and checks the Secure attribute of its Set-Cookie on the wire.
func TestTrustedProxyConsentMessageCookieSecure(t *testing.T) {
	for _, c := range trustedProxyCookieCases {
		t.Run(c.name, func(t *testing.T) {
			a := require.New(t)
			pipeline := newConsentCookiePipeline()
			t.Cleanup(pipeline.TestServer.Close)
			a.NoError(pipeline.Login("bob"))
			c.configure(pipeline)

			pipeline.BrowserClient.AllowAutoRedirect = false
			authorizeUrl, err := pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
				ClientId:     "client",
				ResponseType: "id_token",
				Scope:        "openid",
				RedirectUri:  "https://client/callback",
				State:        "123_state",
				Nonce:        "123_nonce",
			})
			a.NoError(err)
			response, err := pipeline.BrowserClient.Get(authorizeUrl.String())
			a.NoError(err)
			_ = response.Body.Close()
			a.Equal(http.StatusFound, response.StatusCode)
			consentUrl := response.Header.Get("Location")
			a.True(strings.HasPrefix(consentUrl, pipeline.TestServer.URL+"/consent"), "Location = %q", consentUrl)

			pipeline.ConsentResponse = models_messages.NewConsentResponse()
			pipeline.ConsentResponse.ScopesValuesConsented = []string{"openid"}
			request, err := http.NewRequest(http.MethodGet, consentUrl, nil)
			a.NoError(err)
			request.Header.Set("X-Forwarded-Proto", "https")
			response, err = pipeline.BrowserClient.Do(request)
			a.NoError(err)
			_ = response.Body.Close()
			a.True(pipeline.ConsentWasCalled)
			a.Nil(pipeline.ConsentResponse, "consent answer was not granted")

			var written []*http.Cookie
			for _, cookie := range response.Cookies() {
				if strings.Contains(cookie.Name, "ConsentResponse") && cookie.Value != "." {
					written = append(written, cookie)
				}
			}
			a.Len(written, 1, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
			a.Equal(c.wantSecure, written[0].Secure, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
		})
	}
}

// TestTrustedProxyCorrelationCookieSecure serves a handler that writes the
// correlation cookie of the external authentication options, wrapped in
// hosting.ScopeMiddleware over the pipeline root as every host does, and
// checks the Secure attribute of its Set-Cookie on the wire.
func TestTrustedProxyCorrelationCookieSecure(t *testing.T) {
	for _, c := range trustedProxyCookieCases {
		t.Run(c.name, func(t *testing.T) {
			a := require.New(t)
			pipeline := newDiscoveryPipeline()
			t.Cleanup(pipeline.TestServer.Close)
			c.configure(pipeline)

			builder := authcore.NewRemoteOptions().CorrelationCookie()
			server := httptest.NewServer(hosting.ScopeMiddleware(pipeline.Root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				options := builder.Build(r)
				http.SetCookie(w, &http.Cookie{
					Name:     builder.Name() + "test",
					Value:    "N",
					Path:     options.Path,
					HttpOnly: true,
					SameSite: options.SameSite,
					Secure:   options.Secure,
				})
			})))
			t.Cleanup(server.Close)

			request, err := http.NewRequest(http.MethodGet, server.URL+"/signin-test", nil)
			a.NoError(err)
			request.Header.Set("X-Forwarded-Proto", "https")
			response, err := http.DefaultClient.Do(request)
			a.NoError(err)
			_ = response.Body.Close()

			cookies := response.Cookies()
			a.Len(cookies, 1, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
			a.True(strings.HasPrefix(cookies[0].Name, authcore.CorrelationPrefix))
			a.Equal(c.wantSecure, cookies[0].Secure, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
		})
	}
}
