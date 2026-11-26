// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"slices"
	"testing"

	storage_models "github.com/gonewx/wicket/storage/models"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

func TestBackchannelAuthenticationRequestSigningAlgorithms(t *testing.T) {
	cases := map[string]struct {
		declare func(*ServerConfig)
		want    []string
	}{
		"not declared":               {func(*ServerConfig) {}, nil},
		"asymmetric request objects": {(*ServerConfig).RequireAsymmetricRequestObjects, validators_impl.AsymmetricRequestObjectSigningAlgorithms()},
		"high security profile":      {(*ServerConfig).EnableHighSecurityProfile, []string{"PS256", "ES256"}},
		"both": {func(cfg *ServerConfig) {
			cfg.RequireAsymmetricRequestObjects()
			cfg.EnableHighSecurityProfile()
		}, []string{"PS256", "ES256"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, cfg := newAssertionRoot(t)
			tc.declare(cfg)
			got := cfg.BackchannelAuthenticationRequestSigningAlgorithms()
			if !slices.Equal(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("algorithms = %v, want %v", got, tc.want)
			}
			if len(got) == 0 {
				return
			}
			first := got[0]
			got[0] = "HS256"
			if again := cfg.BackchannelAuthenticationRequestSigningAlgorithms(); again[0] != first {
				t.Fatalf("the returned list aliases the server's: %v", again)
			}
		})
	}
	if len(validators_impl.AsymmetricRequestObjectSigningAlgorithms()) != 9 {
		t.Fatal("the asymmetric set is not the nine algorithms")
	}
	var nilConfig *ServerConfig
	if nilConfig.BackchannelAuthenticationRequestSigningAlgorithms() != nil {
		t.Fatal("a nil configuration reports algorithms")
	}
	var features any = nilConfig
	if _, ok := features.(validators_impl.BackchannelRequestSigningAlgorithmFeature); !ok {
		t.Fatal("ServerConfig does not report its backchannel request signing algorithms to client configuration validation")
	}
}

func TestClientConfigurationValidatorReadsBackchannelRequestSigningAlgorithms(t *testing.T) {
	const notEnabled = "client declares a backchannel authentication request signing algorithm but signed backchannel authentication requests are not enabled"
	const notAccepted = "client declares a backchannel authentication request signing algorithm the server does not accept"
	cases := []struct {
		name      string
		declare   func(*ServerConfig)
		algorithm string
		message   string
	}{
		{"off, none registered", func(*ServerConfig) {}, "", ""},
		{"off, registered", func(*ServerConfig) {}, "ES256", notEnabled},
		{"asymmetric, RS256", (*ServerConfig).RequireAsymmetricRequestObjects, "RS256", ""},
		{"asymmetric, HS256", (*ServerConfig).RequireAsymmetricRequestObjects, "HS256", notAccepted},
		{"asymmetric, none", (*ServerConfig).RequireAsymmetricRequestObjects, "none", notAccepted},
		{"profile, RS256", (*ServerConfig).EnableHighSecurityProfile, "RS256", notAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := newAssertionRoot(t)
			tc.declare(cfg)
			client := storage_models.NewClient()
			client.ClientId = "client"
			client.BackchannelAuthenticationRequestSigningAlgorithm = tc.algorithm
			context := validators_contexts.NewClientConfigurationValidationContext(client)
			validators_impl.NewClientConfigurationValidator(cfg).Validate(context)
			if tc.message == "" {
				if !context.IsValid {
					t.Fatalf("IsValid = false (%q), want valid", context.ErrorMessage)
				}
				return
			}
			if context.IsValid || context.ErrorMessage != tc.message {
				t.Fatalf("IsValid = %v (%q), want %q", context.IsValid, context.ErrorMessage, tc.message)
			}
		})
	}
}
