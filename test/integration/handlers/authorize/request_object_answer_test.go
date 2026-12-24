// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/url"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/require"

	models_messages "github.com/gonewx/wicket/models/messages"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// An authorization request carried by a request object finishes after the user
// answered the consent page or cancelled the login page: the callback finds
// the recorded answer and answers the client.
func TestRequestObjectInteractionAnswerReachesTheCallback(t *testing.T) {
	for name, tc := range map[string]struct {
		login     bool
		arrange   func(f *requestObjectFixture)
		wantError string
	}{
		"consent granted": {
			login: true,
			arrange: func(f *requestObjectFixture) {
				f.client.RequireConsent = true
				f.pipeline.ConsentResponse = models_messages.NewConsentResponse()
				f.pipeline.ConsentResponse.ScopesValuesConsented = []string{"openid", "profile"}
			},
		},
		"consent denied": {
			login: true,
			arrange: func(f *requestObjectFixture) {
				f.client.RequireConsent = true
				f.pipeline.ConsentDenied = true
			},
			wantError: "access_denied",
		},
		"login cancelled": {
			arrange:   func(f *requestObjectFixture) { f.pipeline.LoginDenied = true },
			wantError: "access_denied",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRequestObjectFixture(t)
			p := f.pipeline
			if tc.login {
				require.NoError(t, p.Login("bob"))
			}
			tc.arrange(f)

			request := f.requestClaims()
			for _, member := range []string{"acr_values", "display", "login_hint"} {
				delete(request, member)
			}
			signed := signRequestObject(t, f.client.ClientId, p.TestServer.URL, f.rsaJwk, jwa.RS256(), request, "JWT")
			address, err := p.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
				ClientId: f.client.ClientId, ResponseType: "id_token", Extra: url.Values{"request": {signed}},
			})
			require.NoError(t, err)
			p.BrowserClient.AllowAutoRedirect = false

			next := address.String()
			for range 3 {
				response, err := p.BrowserClient.Get(next)
				require.NoError(t, err)
				next = response.Header.Get("Location")
				if strings.HasPrefix(next, "/") {
					next = p.TestServer.URL + next
				}
			}
			require.True(t, strings.HasPrefix(next, "https://client/callback"), "the callback answers the client, got %.120s", next)
			if tc.wantError != "" {
				require.Contains(t, next, "error="+tc.wantError)
			} else {
				require.Contains(t, next, "id_token=")
			}
		})
	}
}
