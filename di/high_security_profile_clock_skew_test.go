// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
)

const clockSkewWarning = "the high security profile changed a clock skew"

// skewRoot returns a root with every feature that has a clock skew enabled.
func skewRoot(t *testing.T, profile bool, assertion, proof, requestObject time.Duration) (*config_options.WicketOptions, *ServerConfig, *bytes.Buffer) {
	t.Helper()
	root, cfg := highSecurityRoot(t)
	logger, out := bufferLogger(slog.LevelWarn)
	cfg.SetLogger(logger)
	if profile {
		cfg.EnableHighSecurityProfile()
	}
	enableHighSecurityPrerequisites(cfg)
	cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{fixedIssuer}, ClockSkew: assertion})
	cfg.EnableDPoP(dpop.Options{ClockSkew: proof})
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.JwtRequestClockSkew = requestObject
	return options, cfg, out
}

func TestHighSecurityProfileBoundsTheClockSkew(t *testing.T) {
	for _, tc := range []struct {
		configured time.Duration
		// invalid values stop Freeze for assertions and proofs, whatever the
		// profile.
		invalid bool
		// off is the skew of assertions and proofs without the profile.
		off time.Duration
		on  time.Duration
		// onRequest is the skew of request objects with the profile.
		onRequest time.Duration
		warns     bool
	}{
		{configured: -time.Second, invalid: true, onRequest: 10 * time.Second, warns: true},
		{configured: 0, off: 60 * time.Second, on: 60 * time.Second, onRequest: 10 * time.Second},
		{configured: time.Second, off: time.Second, on: 10 * time.Second, onRequest: 10 * time.Second, warns: true},
		{configured: 10 * time.Second, off: 10 * time.Second, on: 10 * time.Second, onRequest: 10 * time.Second},
		{configured: 30 * time.Second, off: 30 * time.Second, on: 30 * time.Second, onRequest: 30 * time.Second},
		{configured: time.Minute, off: time.Minute, on: time.Minute, onRequest: time.Minute},
		{configured: 5 * time.Minute, off: 5 * time.Minute, on: time.Minute, onRequest: time.Minute, warns: true},
		{configured: 20 * time.Minute, invalid: true, onRequest: time.Minute, warns: true},
	} {
		for _, profile := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, profile %v", tc.configured, profile), func(t *testing.T) {
				requireWarnings := func(out string, options ...string) {
					t.Helper()
					if got := strings.Count(out, clockSkewWarning); got != len(options) {
						t.Fatalf("%d warnings, want %d: %s", got, len(options), out)
					}
					for _, option := range options {
						if strings.Count(out, "option="+option+" ") != 1 {
							t.Fatalf("no single warning for %s: %s", option, out)
						}
					}
				}

				options, cfg, out := skewRoot(t, profile, 0, 0, tc.configured)
				cfg.Freeze()
				want := tc.configured
				if profile {
					want = tc.onRequest
				}
				if options.JwtRequestClockSkew != want {
					t.Fatalf("request objects: skew %s, want %s", options.JwtRequestClockSkew, want)
				}
				if profile && tc.warns {
					requireWarnings(out.String(), "WicketOptions.JwtRequestClockSkew")
					if values := fmt.Sprintf("configured=%s effective=%s", tc.configured, want); !strings.Contains(out.String(), values) {
						t.Fatalf("the warning lacks %q: %s", values, out.String())
					}
				} else {
					requireWarnings(out.String())
				}

				if tc.invalid {
					_, cfg, _ = skewRoot(t, profile, tc.configured, 0, 0)
					if text := panicText(t, cfg.Freeze); !strings.HasPrefix(text, "private_key_jwt options invalid: ClockSkew ") {
						t.Fatalf("panic text %q", text)
					}
					_, cfg, _ = skewRoot(t, profile, 0, tc.configured, 0)
					if text := panicText(t, cfg.Freeze); !strings.HasPrefix(text, "dpop options invalid: ClockSkew ") {
						t.Fatalf("panic text %q", text)
					}
					return
				}
				_, cfg, out = skewRoot(t, profile, tc.configured, tc.configured, 0)
				cfg.Freeze()
				want = tc.off
				if profile {
					want = tc.on
				}
				if got := cfg.PrivateKeyJwtOptions().ClockSkew; got != want {
					t.Fatalf("assertions: skew %s, want %s", got, want)
				}
				if got := cfg.DPoPOptions().ClockSkew; got != want {
					t.Fatalf("proofs: skew %s, want %s", got, want)
				}
				if profile && tc.warns {
					requireWarnings(out.String(), "clientassertion.Options.ClockSkew", "dpop.Options.ClockSkew")
				} else {
					requireWarnings(out.String())
				}
			})
		}
	}
	t.Run("every field at once", func(t *testing.T) {
		_, cfg, out := skewRoot(t, true, time.Second, 2*time.Minute, 5*time.Minute)
		cfg.Freeze()
		for _, want := range []string{
			"option=clientassertion.Options.ClockSkew configured=1s effective=10s",
			"option=dpop.Options.ClockSkew configured=2m0s effective=1m0s",
			"option=WicketOptions.JwtRequestClockSkew configured=5m0s effective=1m0s",
		} {
			if strings.Count(out.String(), want) != 1 {
				t.Fatalf("no single warning %q: %s", want, out.String())
			}
		}
	})
	t.Run("features not enabled", func(t *testing.T) {
		_, cfg := newAssertionRoot(t)
		cfg.Freeze()
		if got := cfg.DPoPOptions().ClockSkew; got != 0 {
			t.Fatalf("proofs: skew %s without DPoP", got)
		}
	})
	t.Run("options bound while the profile is enabled", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		logger, out := bufferLogger(slog.LevelWarn)
		cfg.SetLogger(logger)
		enableHighSecurityPrerequisites(cfg)
		cfg.EnableHighSecurityProfile()
		before := &config_options.WicketOptions{JwtRequestClockSkew: 2 * time.Minute}
		cfg.bindHighSecurityProfileOptions(before)
		cfg.Freeze()
		if before.JwtRequestClockSkew != time.Minute || strings.Count(out.String(), clockSkewWarning) != 1 {
			t.Fatalf("skew %s, log %s", before.JwtRequestClockSkew, out.String())
		}
		after := &config_options.WicketOptions{}
		cfg.bindHighSecurityProfileOptions(after)
		if after.JwtRequestClockSkew != 10*time.Second {
			t.Fatalf("skew %s of options bound after Freeze", after.JwtRequestClockSkew)
		}
	})
}

func TestHighSecurityProfileRequiresAStringAudience(t *testing.T) {
	for _, tc := range []struct{ profile, declared, want bool }{
		{false, false, false}, {false, true, true}, {true, false, true}, {true, true, true},
	} {
		_, cfg := highSecurityRoot(t)
		enableHighSecurityPrerequisites(cfg)
		cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{fixedIssuer}, RequireStringAudience: tc.declared})
		if tc.profile {
			cfg.EnableHighSecurityProfile()
		}
		cfg.Freeze()
		if got := cfg.PrivateKeyJwtOptions().RequireStringAudience; got != tc.want {
			t.Fatalf("profile %v, declared %v: %v, want %v", tc.profile, tc.declared, got, tc.want)
		}
	}
}
