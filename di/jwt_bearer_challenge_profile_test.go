// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	optspkg "github.com/gonewx/wicket/di/options"
)

// TestHighSecurityProfileBearerChallenge checks that the container's JWT
// bearer options carry IncludeBearerChallenge exactly while the high
// security profile is enabled, and that the handler the container builds
// then answers a request without a token with WWW-Authenticate: Bearer.
func TestHighSecurityProfileBearerChallenge(t *testing.T) {
	for name, enabled := range map[string]bool{"profile off": false, "profile on": true} {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			enableHighSecurityPrerequisites(cfg)
			if enabled {
				cfg.EnableHighSecurityProfile()
			}
			cfg.Freeze()

			options, err := godi.GetRequired[optspkg.OptionsMonitor[*jwt.Options]](root).CurrentValue()
			if err != nil {
				t.Fatalf("CurrentValue: %v", err)
			}
			if options.IncludeBearerChallenge != enabled {
				t.Fatalf("IncludeBearerChallenge = %v, want %v", options.IncludeBearerChallenge, enabled)
			}

			scope := root.CreateScope()
			defer scope.Close()
			handler := godi.GetRequiredKeyed[auth.Handler](scope, wicket.JwtBearerAuthenticationScheme)
			request := httptest.NewRequest(http.MethodGet, "/api", nil)
			response := httptest.NewRecorder()
			if err := handler.Initialize(request, response, auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")); err != nil {
				t.Fatalf("Initialize: %v", err)
			}
			if err := handler.Challenge(nil); err != nil {
				t.Fatalf("Challenge: %v", err)
			}

			if response.Code != http.StatusUnauthorized {
				t.Fatalf("status %d", response.Code)
			}
			got := response.Header().Values("WWW-Authenticate")
			if enabled {
				if len(got) != 1 || got[0] != "Bearer" {
					t.Fatalf("WWW-Authenticate %q, want [Bearer]", got)
				}
			} else if len(got) != 0 {
				t.Fatalf("WWW-Authenticate %q without the profile", got)
			}
		})
	}
}

// TestHighSecurityProfileBearerChallengeExpiredToken checks the error
// details of the container-built handler's challenge: the container options
// come from jwt.NewOptions, so IncludeErrorDetails is true. The container
// options carry no verification key; the test adds one to the options the
// handler loaded so the token fails as expired rather than unverifiable.
func TestHighSecurityProfileBearerChallengeExpiredToken(t *testing.T) {
	root, cfg := highSecurityRoot(t)
	enableHighSecurityPrerequisites(cfg)
	cfg.EnableHighSecurityProfile()
	cfg.Freeze()

	key, err := jwk.Import([]byte(strings.Repeat("k", 64)))
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	if err := key.Set(jwk.KeyIDKey, "profile-test"); err != nil {
		t.Fatalf("Set kid: %v", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.HS256()); err != nil {
		t.Fatalf("Set alg: %v", err)
	}
	keys := jwk.NewSet()
	if err := keys.AddKey(key); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	token := jwxjwt.New()
	if err := token.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("Set exp: %v", err)
	}
	signed, err := jwxjwt.Sign(token, jwxjwt.WithKey(jwa.HS256(), key))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	scope := root.CreateScope()
	defer scope.Close()
	handler := godi.GetRequiredKeyed[auth.Handler](scope, wicket.JwtBearerAuthenticationScheme)
	request := httptest.NewRequest(http.MethodGet, "/api", nil)
	request.Header.Set("Authorization", "Bearer "+string(signed))
	response := httptest.NewRecorder()
	if err := handler.Initialize(request, response, auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	bearer, ok := handler.(*jwt.Handler)
	if !ok {
		t.Fatalf("handler %T", handler)
	}
	if !bearer.Options.IncludeErrorDetails {
		t.Fatal("container options lack IncludeErrorDetails")
	}
	bearer.Options.TokenValidationParameters.Keys = keys
	bearer.Options.TokenValidationParameters.ValidTypes = []string{"JWT"}
	if err := handler.Challenge(nil); err != nil {
		t.Fatalf("Challenge: %v", err)
	}

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", response.Code)
	}
	want := `Bearer error="invalid_token", error_description="The token expired"`
	if got := response.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != want {
		t.Fatalf("WWW-Authenticate %q, want [%s]", got, want)
	}
}
