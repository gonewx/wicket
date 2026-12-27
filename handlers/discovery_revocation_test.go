// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// A host is told that an entry of its own is not shown, unless it says the
// same as the server.
func TestSettleRevocationAuthenticationAdvertisement(t *testing.T) {
	t.Parallel()

	const methods, algorithms = "revocation_endpoint_auth_methods_supported", "revocation_endpoint_auth_signing_alg_values_supported"
	for name, tc := range map[string]struct {
		custom     map[string]any
		advertised bool
		warned     []string
	}{
		"no entry of the host":      {advertised: true},
		"the same value":            {custom: map[string]any{methods: []any{"private_key_jwt"}, algorithms: []string{"ES256"}}, advertised: true},
		"another value":             {custom: map[string]any{methods: []string{"none"}}, advertised: true, warned: []string{methods}},
		"both differ":               {custom: map[string]any{methods: []string{"none"}, algorithms: []any{"HS256"}}, advertised: true, warned: []string{methods, algorithms}},
		"the endpoint is not shown": {custom: map[string]any{methods: []string{"private_key_jwt"}}, warned: []string{methods}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			document := map[string]any{
				wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported: []string{"private_key_jwt"},
				wicket.DiscoveryTokenEndpointAuthSigningAlgorithmsSupported: []string{"ES256"},
			}
			if tc.advertised {
				document[wicket.DiscoveryRevocationEndpoint] = "https://issuer.example/connect/revocation"
			}
			for key, value := range tc.custom {
				document[key] = value
			}
			logs := &bytes.Buffer{}

			settleRevocationAuthenticationAdvertisement(document, slog.New(slog.NewTextHandler(logs, nil)))

			for key, want := range map[string]any{methods: []string{"private_key_jwt"}, algorithms: []string{"ES256"}} {
				got, shown := document[key]
				if shown != tc.advertised || shown && !reflect.DeepEqual(got, want) {
					t.Errorf("%s is %v, want %v shown %v", key, got, want, tc.advertised)
				}
			}
			if got := strings.Count(logs.String(), "level=WARN"); got != len(tc.warned) {
				t.Errorf("%d warnings, want %d: %s", got, len(tc.warned), logs)
			}
			for _, key := range tc.warned {
				if !strings.Contains(logs.String(), "entry named "+key+" is ignored") {
					t.Errorf("no warning about %s: %s", key, logs)
				}
			}
		})
	}
}
