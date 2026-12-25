// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
)

const fixedIssuer = "https://as.example"

func TestPrivateKeyJwtNeedsAFixedIssuer(t *testing.T) {
	const missing = "WicketOptions.IssuerUri"
	requireMissing := func(t *testing.T, cfg *ServerConfig) {
		t.Helper()
		text := panicText(t, cfg.Freeze)
		if !strings.HasPrefix(text, "private_key_jwt") || !strings.Contains(text, missing) || !strings.Contains(text, "clientassertion.Options.Issuers") {
			t.Fatalf("panic text %q does not name both settings", text)
		}
	}
	for name, high := range map[string]bool{"without the profile": false, "with the profile": true} {
		t.Run(name, func(t *testing.T) {
			assemble := func(t *testing.T, issuerUri string, issuers []string) *ServerConfig {
				t.Helper()
				root, cfg := highSecurityRoot(t)
				enableHighSecurityPrerequisites(cfg)
				cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: issuers})
				if high {
					cfg.EnableHighSecurityProfile()
				}
				godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = issuerUri
				return cfg
			}
			requireMissing(t, assemble(t, "", nil))
			requireMissing(t, assemble(t, "", []string{}))
			requireMissing(t, assemble(t, "/", nil))
			assemble(t, fixedIssuer, nil).Freeze()
			assemble(t, "", []string{fixedIssuer}).Freeze()
		})
	}
	t.Run("no bound options", func(t *testing.T) {
		assemble := func(issuers []string) *ServerConfig {
			cfg := NewServerConfig()
			cfg.AllowInMemoryFallback()
			cfg.AllowInMemoryReplayRegistryFallback()
			cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: issuers})
			return cfg
		}
		requireMissing(t, assemble(nil))
		assemble([]string{fixedIssuer}).Freeze()
	})
	t.Run("every bound value is checked", func(t *testing.T) {
		root, cfg := newAssertionRoot(t)
		cfg.AllowInMemoryReplayRegistryFallback()
		cfg.EnablePrivateKeyJwt(clientassertion.Options{})
		godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = fixedIssuer
		cfg.bindHighSecurityProfileOptions(config_options.NewWicketOptions())
		requireMissing(t, cfg)
	})
	t.Run("malformed list", func(t *testing.T) {
		_, cfg := newAssertionRoot(t)
		cfg.AllowInMemoryReplayRegistryFallback()
		cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{fixedIssuer + "/"}})
		if text := panicText(t, cfg.Freeze); !strings.HasPrefix(text, "private_key_jwt options invalid: ") {
			t.Fatalf("panic text %q", text)
		}
	})
	t.Run("feature not enabled", func(t *testing.T) {
		_, cfg := newAssertionRoot(t)
		cfg.Freeze()
	})
}

func TestPrivateKeyJwtIssuersHoldTheIssuerUri(t *testing.T) {
	assemble := func(t *testing.T, issuerUri string, issuers ...string) *ServerConfig {
		t.Helper()
		root, cfg := newAssertionRoot(t)
		cfg.AllowInMemoryReplayRegistryFallback()
		cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: issuers})
		godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = issuerUri
		return cfg
	}
	for _, issuerUri := range []string{fixedIssuer, fixedIssuer + "/", fixedIssuer + "//"} {
		assemble(t, issuerUri, "https://other.example", fixedIssuer).Freeze()
	}
	for _, issuerUri := range []string{fixedIssuer + "/tenant", "https://AS.example", "http://as.example", "/"} {
		text := panicText(t, assemble(t, issuerUri, "https://other.example", fixedIssuer).Freeze)
		if !strings.Contains(text, "WicketOptions.IssuerUri") || !strings.Contains(text, "is not in clientassertion.Options.Issuers") {
			t.Fatalf("%s: panic text %q", issuerUri, text)
		}
	}
}

func TestPrivateKeyJwtIssuersAreCopies(t *testing.T) {
	cfg := NewServerConfig()
	issuers := []string{fixedIssuer}
	cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: issuers})
	issuers[0] = "https://changed.example"
	cfg.PrivateKeyJwtOptions().Issuers[0] = "https://changed.example"
	if got := cfg.PrivateKeyJwtOptions().Issuers; len(got) != 1 || got[0] != fixedIssuer {
		t.Fatalf("issuers %v changed after the declaration", got)
	}
}

func TestPrivateKeyJwtWarnsAboutTheMutualTlsHost(t *testing.T) {
	const warning = "private_key_jwt cannot be used at the mutual TLS host"
	for name, tc := range map[string]struct {
		issuerUri string
		domain    string
		noTls     bool
		noJwt     bool
		want      bool
	}{
		"listed issuers and a host":  {domain: "mtls.as.example", want: true},
		"listed issuers and a label": {domain: "mtls", want: true},
		"fixed issuer":               {issuerUri: fixedIssuer, domain: "mtls.as.example"},
		"no host":                    {},
		"no mutual TLS":              {domain: "mtls.as.example", noTls: true},
		"no private_key_jwt":         {domain: "mtls.as.example", noJwt: true},
	} {
		t.Run(name, func(t *testing.T) {
			root, cfg := newAssertionRoot(t)
			logger, out := bufferLogger(slog.LevelWarn)
			cfg.SetLogger(logger)
			cfg.AllowInMemoryReplayRegistryFallback()
			if !tc.noJwt {
				cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{fixedIssuer, "https://mtls.as.example"}})
			}
			if !tc.noTls {
				cfg.EnableClientCertificateAuthentication(clientcert.Options{})
			}
			options := godi.GetRequired[*config_options.WicketOptions](root)
			options.IssuerUri = tc.issuerUri
			options.MutualTls.DomainName = tc.domain
			cfg.Freeze()
			if got := strings.Count(out.String(), warning); got != map[bool]int{true: 1}[tc.want] {
				t.Fatalf("%d warnings, want one: %v: %s", got, tc.want, out.String())
			}
		})
	}
}
