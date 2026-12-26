// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// startResourceServer serves an API that accepts the bearer tokens of issuer.
func startResourceServer(t *testing.T, issuer *keyFlowServer, audience string) *httptest.Server {
	t.Helper()
	keys := issuer.keySet()
	options := optspkg.NewOptionsMonitor(optspkg.NewOptionsFactory([]optspkg.ConfigureOptions[*jwt.Options]{
		optspkg.NewConfigureNameOptions(wicket.JwtBearerAuthenticationScheme, func(o *jwt.Options) error {
			o.Audience = audience
			o.IncludeBearerChallenge = true
			o.TokenValidationParameters.ValidIssuer = keyFlowIssuer
			o.TokenValidationParameters.Keys = keys
			return nil
		}),
	}, nil, nil))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := jwt.NewHandler(options, slog.New(slog.DiscardHandler), services_impl.SystemClock{})
		if err := handler.Initialize(r, w, auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")); err != nil {
			t.Errorf("Initialize: %v", err)
			return
		}
		if result, err := handler.Authenticate(); err == nil && result.Succeeded() {
			return
		}
		if err := handler.Challenge(nil); err != nil {
			t.Errorf("Challenge: %v", err)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

// callApi returns the status and the challenge an API answers a token with.
func callApi(t *testing.T, api *httptest.Server, token string) (int, string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, api.URL, nil)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := api.Client().Do(request)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, response.Header.Get("WWW-Authenticate")
}

// signedIntrospection returns the signed answer of the introspection endpoint
// about a token.
func (s *keyFlowServer) signedIntrospection(token string) string {
	s.t.Helper()
	request, err := http.NewRequest(http.MethodPost, s.http.URL+"/connect/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	if err != nil {
		s.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/token-introspection+jwt")
	request.SetBasicAuth("api-resource", keyFlowSecret)
	response, err := s.http.Client().Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	if got := response.Header.Get("Content-Type"); response.StatusCode != http.StatusOK || got != "application/token-introspection+jwt" {
		s.t.Fatalf("introspection answered %d %q: %s", response.StatusCode, got, body)
	}
	return string(body)
}

// sign has the server sign a token of its own.
func (s *keyFlowServer) sign(tokenType, audience string) string {
	s.t.Helper()
	scope := s.root.CreateScope()
	defer scope.Close()
	token, err := godi.GetRequired[services.TokenCreationService](scope).CreateToken(context.Background(), &storage_models.Token{
		Type:      tokenType,
		Issuer:    keyFlowIssuer,
		Audiences: []string{audience},
		Lifetime:  300,
		Claims:    []*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice"))},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return token
}

// An API accepts the access tokens of the server and none of the other tokens
// signed with the same key.
func TestResourceServerAcceptsOnlyAccessTokens(t *testing.T) {
	t.Parallel()
	const typeRefused = `Bearer error="invalid_token", error_description="The token type is not accepted"`
	const audienceRefused = `Bearer error="invalid_token", error_description="The token audience is invalid"`
	for name, tokenType := range map[string]string{"at+jwt": "at+jwt", "JWT": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			issuer := startKeyFlowServer(t, func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
				withKeys(keymgmt.NewMemoryRecordStore(), dataProtectionKeyOf(1), nil)(cfg, options)
				options.AccessTokenJwtType = tokenType
			})
			accessToken := issuer.issue()
			if got := jwtPart(t, accessToken, 0)["typ"]; got != name {
				t.Fatalf("the server issues access tokens of type %v", got)
			}
			introspection := issuer.signedIntrospection(accessToken)
			identityToken := issuer.sign(wicket.TokenTypesIdentityToken, "machine")
			logoutToken := issuer.sign(services_impl.TokenTypesLogoutToken, "api-resource")

			for scene, audience := range map[string]string{"with an audience": "api-resource", "without an audience": ""} {
				t.Run(scene, func(t *testing.T) {
					api := startResourceServer(t, issuer, audience)
					accessStatus, accessChallenge := http.StatusOK, ""
					identityChallenge := audienceRefused
					if audience == "" {
						identityChallenge = typeRefused
						if name == "JWT" {
							accessStatus, accessChallenge = http.StatusUnauthorized, typeRefused
						}
					}
					var group sync.WaitGroup
					for range 20 {
						group.Go(func() {
							if status, challenge := callApi(t, api, accessToken); status != accessStatus || challenge != accessChallenge {
								t.Errorf("access token: %d %q, want %d %q", status, challenge, accessStatus, accessChallenge)
							}
						})
					}
					group.Wait()
					for _, refused := range []struct{ kind, token, challenge string }{
						{"introspection response", introspection, typeRefused},
						{"logout token", logoutToken, typeRefused},
						{"identity token", identityToken, identityChallenge},
						{"no token", "", "Bearer"},
					} {
						if status, challenge := callApi(t, api, refused.token); status != http.StatusUnauthorized || challenge != refused.challenge {
							t.Errorf("%s: %d %q, want 401 %q", refused.kind, status, challenge, refused.challenge)
						}
					}
				})
			}
		})
	}
}
