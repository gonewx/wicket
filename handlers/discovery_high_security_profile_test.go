// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/tokens"
)

// highSecuritySigningDocument returns the generated document plus the ID
// token and request object signing algorithm lists of a default assembly.
func highSecuritySigningDocument(idToken, requestObject any) map[string]any {
	document := generatedDocument(false)
	if idToken != nil {
		document[wicket.DiscoveryIdTokenSigningAlgorithmsSupported] = idToken
	}
	if requestObject != nil {
		document[wicket.DiscoveryRequestObjectSigningAlgorithmsSupported] = requestObject
	}
	return document
}

func serveHighSecuritySigningDocument(t *testing.T, document map[string]any, options *config_options.WicketOptions, profile bool, credentials []*tokens.SigningCredentials) map[string]any {
	t.Helper()
	handler := NewDiscoveryHandler(
		&fakeDiscoveryResponseGenerator{document: document},
		&fakeServerUrls{base: advertisementBaseUrl},
		&fakeIssuerNameService{issuer: advertisementBaseUrl},
		options,
		registeredEndpointPaths,
		noOpBackChannelLogout{},
		fakeSecretsListParser{},
		quietLogger(),
	)
	handler.ServeAsymmetricRequestObjectsOnly()
	if profile {
		handler.ServeHighSecurityProfile()
	}
	handler.ServeSignedIntrospection(&fakeSigningKeys{all: credentials})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, advertisementBaseUrl+wicket.ProtocolRoutePathsDiscoveryConfiguration, nil)
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	var served map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &served); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	return served
}

func TestDiscoveryHighSecurityProfileSigningAlgorithms(t *testing.T) {
	generatedTwelve := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512"}
	asymmetricNine := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}
	credentials := []*tokens.SigningCredentials{{Algorithm: "RS256"}, {Algorithm: "ES256"}, {Algorithm: "PS256"}}
	keys := []string{
		wicket.DiscoveryIdTokenSigningAlgorithmsSupported,
		wicket.DiscoveryRequestObjectSigningAlgorithmsSupported,
		wicket.DiscoveryBackchannelAuthenticationRequestSigningAlgValuesSupported,
		wicket.DiscoveryIntrospectionSigningAlgValuesSupported,
	}

	cases := []struct {
		name        string
		profile     bool
		document    map[string]any
		custom      map[string]any
		credentials []*tokens.SigningCredentials
		want        map[string][]string
	}{
		{
			name:        "profile narrows the four keys",
			profile:     true,
			document:    highSecuritySigningDocument([]string{"RS256", "PS256", "ES256"}, generatedTwelve),
			credentials: credentials,
			want: map[string][]string{
				keys[0]: {"PS256", "ES256"},
				keys[1]: {"PS256", "ES256"},
				keys[2]: {"PS256", "ES256"},
				keys[3]: {"ES256", "PS256"},
			},
		},
		{
			name:        "profile filters lists decoded from JSON",
			profile:     true,
			document:    highSecuritySigningDocument([]any{"ES256", 7, "RS256"}, []any{"HS256", "PS256"}),
			credentials: credentials[1:2],
			want: map[string][]string{
				keys[0]: {"ES256"},
				keys[1]: {"PS256"},
				keys[2]: {"PS256", "ES256"},
				keys[3]: {"ES256"},
			},
		},
		{
			name:        "profile removes lists left empty",
			profile:     true,
			document:    highSecuritySigningDocument([]string{"RS256"}, []string{"RS384", "HS256"}),
			credentials: credentials[:1],
			want: map[string][]string{
				keys[2]: {"PS256", "ES256"},
			},
		},
		{
			name:     "profile narrows a custom CIBA entry",
			profile:  true,
			document: highSecuritySigningDocument([]string{"ES256"}, generatedTwelve),
			custom:   map[string]any{keys[2]: []string{"RS256", "PS256"}},
			want: map[string][]string{
				keys[0]: {"ES256"},
				keys[1]: {"PS256", "ES256"},
				keys[2]: {"PS256", "ES256"},
			},
		},
		{
			name:        "without the profile nothing is narrowed",
			document:    highSecuritySigningDocument([]string{"RS256", "PS256", "ES256"}, generatedTwelve),
			credentials: credentials,
			want: map[string][]string{
				keys[0]: {"RS256", "PS256", "ES256"},
				keys[1]: asymmetricNine,
				keys[2]: asymmetricNine,
				keys[3]: {"RS256", "ES256", "PS256"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := config_options.NewWicketOptions()
			if tc.custom != nil {
				options.Discovery.CustomEntries = tc.custom
				for key, value := range tc.custom {
					tc.document[key] = value
				}
			}
			served := serveHighSecuritySigningDocument(t, tc.document, options, tc.profile, tc.credentials)
			for _, key := range keys {
				raw, present := served[key]
				want, expected := tc.want[key]
				if present != expected {
					t.Fatalf("%s present = %v (%v), want %v", key, present, raw, expected)
				}
				if !present {
					continue
				}
				if got := stringList(t, raw); !slices.Equal(got, want) {
					t.Fatalf("%s = %v, want %v", key, got, want)
				}
			}
		})
	}
}
