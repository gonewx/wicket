// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/storage/models"
)

const invalidClient = "the configuration of a client is invalid: every request that names it is refused"

// What is refused at every request is named at the start, and nothing else is.
func TestInvalidStaticClientsAreNamedAtTheStart(t *testing.T) {
	for name, tc := range map[string]struct {
		configure func(*setup)
		warns     bool
	}{
		"valid":                  {func(*setup) {}, false},
		"unknown method":         {func(s *setup) { s.client.TokenEndpointAuthMethod = "unknown" }, true},
		"private_key_jwt is off": {func(s *setup) { s.client.TokenEndpointAuthMethod = "private_key_jwt" }, true},
		"algorithms without it":  {func(s *setup) { s.client.TokenEndpointAuthSigningAlgorithms = []string{"RS256"} }, true},
		"tls_client_auth is off": {func(s *setup) {
			s.client.TokenEndpointAuthMethod, s.client.TlsClientAuthSanDns = "tls_client_auth", "a"
		}, true},
		"unused subject":          {func(s *setup) { s.client.TlsClientAuthSanDns = "a" }, true},
		"certificate bound":       {func(s *setup) { s.client.TlsClientCertificateBoundAccessTokens = true }, true},
		"pushed requests are off": {func(s *setup) { s.client.RequirePushedAuthorizationRequests = true }, true},
		"negative lifetime":       {func(s *setup) { s.client.RequestUriLifetime = -1 }, true},
		"DPoP is off":             {func(s *setup) { s.client.RequireDPoP = true }, true},
		"DPoP in the browser": {func(s *setup) {
			s.config.EnableDPoP(dpop.Options{})
			s.client.RequireDPoP, s.client.AllowAccessTokensViaBrowser = true, true
		}, true},
		"CIBA algorithm": {func(s *setup) { s.client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256" }, true},
		"nil claim":      {func(s *setup) { s.client.Claims = append(s.client.Claims, nil) }, true},
		"unaccepted algorithm": {func(s *setup) {
			s.config.EnablePrivateKeyJwt(clientassertion.Options{})
			s.client.TokenEndpointAuthMethod, s.client.TokenEndpointAuthSigningAlgorithms = "private_key_jwt", []string{"HS256"}
		}, true},
		"no key set": {func(s *setup) {
			s.config.EnableClientCertificateAuthentication(clientcert.Options{})
			s.client.TokenEndpointAuthMethod = "self_signed_tls_client_auth"
		}, true},
		// The features are declared after the clients.
		"DPoP": {func(s *setup) {
			s.client.RequireDPoP = true
			s.config.SetClients([]*models.Client{s.client})
			s.config.EnableDPoP(dpop.Options{})
		}, false},
		"CIBA algorithm of signed requests": {func(s *setup) {
			s.client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
			s.config.RequireAsymmetricRequestObjects()
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			secret := ""
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.config.SetReplayRegistry(replay.NewMemoryRegistry())
				s.client.ClientSecrets[0].Description = "a secret"
				secret = s.client.ClientSecrets[0].Value
				tc.configure(s)
			})
			var reasons []string
			for _, record := range log.take() {
				if record.message == invalidClient {
					if record.level != slog.LevelWarn || record.attrs["clientId"].String() != "app" || len(record.attrs) != 2 {
						t.Errorf("%v", record)
					}
					if text := fmt.Sprint(record); strings.Contains(text, "a secret") || strings.Contains(text, secret) {
						t.Errorf("the log names the secret: %s", text)
					}
					reasons = append(reasons, record.attrs["reason"].String())
				}
			}
			if (len(reasons) == 1) != tc.warns || len(reasons) > 1 {
				t.Errorf("reasons %q, want one: %v", reasons, tc.warns)
			}
			// The requests agree, in the same words.
			post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
			refused := ""
			for _, record := range log.take() {
				if record.message == "Invalid client configuration for client." {
					refused = record.attrs["errorMessage"].String()
				}
			}
			if (refused != "") != tc.warns || tc.warns && len(reasons) == 1 && refused != reasons[0] {
				t.Errorf("refused with %q, named at the start with %q", refused, reasons)
			}
		})
	}
}

// A client that is switched off is refused whatever its configuration is.
func TestInvalidStaticClientsThatAreOffOrMissing(t *testing.T) {
	log := &recordedLog{}
	tokenServer(t, func(s *setup) {
		s.config.SetLogger(slog.New(log))
		off := *s.client
		off.ClientId, off.Enabled, off.RequireDPoP = "off", false, true
		s.config.SetClients([]*models.Client{nil, s.client, &off})
	})
	for _, record := range log.take() {
		if record.message == invalidClient {
			t.Errorf("%v", record)
		}
	}
}
