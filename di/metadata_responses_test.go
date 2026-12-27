// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/pushedauth"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
)

var metadataPaths = []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}

func metadata(t *testing.T, h http.Handler, path string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://issuer.example"+path, nil))
	var document map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &document); w.Code != 200 || err != nil {
		t.Fatalf("%s: %d %v %s", path, w.Code, err, w.Body)
	}
	return document
}

func useHighSecurity(s *setup) {
	s.config.AllowInMemoryReplayRegistryFallback()
	s.config.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	s.config.SetPushedAuthorizationDataProtectionProvider(reversible{})
	s.config.EnablePushedAuthorizationRequests(pushedauth.Options{})
	s.config.EnableDPoP(dpop.Options{})
	s.config.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{s.options.IssuerUri}})
	s.config.EnableHighSecurityProfile()
	s.options.KeyManagement.AllowedAlgorithms = []string{"ES256"}
	s.options.KeyManagement.DefaultAlgorithm = "ES256"
	s.config.SetClients([]*models.Client{})
}

// A key set has to have the member keys (RFC 7517 section 5), so an empty one
// is not left out as an empty list of the metadata is.
func TestEmptyKeySetHasKeys(t *testing.T) {
	h := tokenServer(t, func(s *setup) { s.options.KeyManagement.Enabled = false })
	document := metadata(t, h, "/.well-known/openid-configuration/jwks")
	if keys, ok := document["keys"].([]any); !ok || len(keys) != 0 {
		t.Errorf("%v, want an empty list of keys", document)
	}
}

func TestMetadataResponses(t *testing.T) {
	const (
		methods           = "token_endpoint_auth_methods_supported"
		revocationMethods = "revocation_endpoint_auth_methods_supported"
		algorithms        = "token_endpoint_auth_signing_alg_values_supported"
		revocationAlgs    = "revocation_endpoint_auth_signing_alg_values_supported"
	)
	assertions := func(s *setup) {
		s.config.AllowInMemoryReplayRegistryFallback()
		s.config.EnablePrivateKeyJwt(clientassertion.Options{})
	}

	t.Run("HEAD", func(t *testing.T) {
		h := tokenServer(t, func(s *setup) {
			s.options.ServerSideSessions.Enabled = true
			s.config.SetSessionCookieDataProtectionProvider(reversible{})
		})
		for _, path := range append([]string{"/.well-known/openid-configuration/jwks", "/connect/checksession"}, metadataPaths...) {
			answers := map[string]*httptest.ResponseRecorder{}
			for _, method := range []string{"GET", "HEAD", "POST"} {
				answers[method] = httptest.NewRecorder()
				h.ServeHTTP(answers[method], httptest.NewRequest(method, "https://issuer.example"+path, nil))
			}
			if head, get := answers["HEAD"], answers["GET"]; get.Code != 200 || head.Code != 200 || !reflect.DeepEqual(head.Header(), get.Header()) {
				t.Errorf("%s: HEAD %d %v, GET %d %v", path, head.Code, head.Header(), get.Code, get.Header())
			}
			if refused := answers["POST"]; refused.Code != 405 || refused.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s: POST %d, Allow %q", path, refused.Code, refused.Header().Get("Allow"))
			}
		}
		// These act on what they are sent, so they do not take HEAD.
		for _, path := range []string{"/connect/authorize/callback", "/connect/endsession/callback"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("HEAD", "https://issuer.example"+path, nil))
			if w.Code != 405 || w.Header().Get("Allow") != "GET" {
				t.Errorf("%s: %d, Allow %q", path, w.Code, w.Header().Get("Allow"))
			}
		}
	})

	t.Run("no empty lists", func(t *testing.T) {
		h := tokenServer(t, func(s *setup) {
			s.config.SetIdentityScopes(nil)
			s.options.Discovery.CustomEntries = map[string]any{"display_values_supported": []string{}, "ui_locales_supported": []any{}, "vendor": map[string]any{}, "acr_values_supported": []string{"1"}}
		})
		for _, path := range metadataPaths {
			document := metadata(t, h, path)
			for key, value := range document {
				if list, ok := value.([]any); ok && len(list) == 0 || value == nil {
					t.Errorf("%s: %s is %v", path, key, value)
				}
			}
			if _, kept := document["vendor"]; !kept || document["acr_values_supported"] == nil {
				t.Errorf("%s: another entry of the host is missing: %v", path, document)
			}
		}
	})

	t.Run("revocation endpoint", func(t *testing.T) {
		for name, tc := range map[string]struct {
			configure        func(*setup)
			methods, signing bool
		}{
			"plain":             {func(*setup) {}, true, false},
			"client assertions": {assertions, true, true},
			"switched off":      {func(s *setup) { assertions(s); s.options.Endpoints.EnableTokenRevocationEndpoint = false }, false, false},
			"methods not shown": {func(s *setup) { assertions(s); s.options.Discovery.ShowTokenEndpointAuthenticationMethods = false }, false, false},
			"high security":     {useHighSecurity, true, true},
			"entries of the host, on": {func(s *setup) {
				assertions(s)
				s.options.Discovery.CustomEntries = map[string]any{revocationMethods: []string{"none"}, revocationAlgs: []string{"HS256"}}
			}, true, true},
			"entries of the host, off": {func(s *setup) {
				s.options.Endpoints.EnableTokenRevocationEndpoint = false
				s.options.Discovery.CustomEntries = map[string]any{revocationMethods: []string{"none"}, revocationAlgs: []string{"HS256"}}
			}, false, false},
		} {
			t.Run(name, func(t *testing.T) {
				h := tokenServer(t, tc.configure)
				for _, path := range metadataPaths {
					document := metadata(t, h, path)
					for key, want := range map[string]struct {
						shown bool
						same  string
					}{revocationMethods: {tc.methods, methods}, revocationAlgs: {tc.signing, algorithms}} {
						value, shown := document[key]
						if shown != want.shown || shown && !reflect.DeepEqual(value, document[want.same]) {
							t.Errorf("%s: %s is %v, %s is %v", path, key, value, want.same, document[want.same])
						}
					}
					if name == "high security" && (!reflect.DeepEqual(document[revocationMethods], []any{"private_key_jwt"}) || !reflect.DeepEqual(document[revocationAlgs], []any{"PS256", "ES256"})) {
						t.Errorf("%s: the profile does not narrow %v, %v", path, document[revocationMethods], document[revocationAlgs])
					}
				}
			})
		}
	})
}

func TestMetadataIsNotCachedWithAnIntervalOfZero(t *testing.T) {
	h := tokenServer(t, func(s *setup) { s.options.Discovery.ResponseCacheInterval = new(int) })
	for _, path := range append([]string{"/.well-known/openid-configuration/jwks"}, metadataPaths...) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://issuer.example"+path, nil))
		control := strings.Join(w.Header().Values("Cache-Control"), ", ")
		if w.Code != 200 || !strings.Contains(control, "no-store") || !strings.Contains(control, "no-cache") {
			t.Errorf("%s: %d, Cache-Control %q", path, w.Code, control)
		}
	}
}
