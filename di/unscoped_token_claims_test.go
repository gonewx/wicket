// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/claims"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestUnscopedTokenClaimsAreOffByDefault(t *testing.T) {
	t.Parallel()

	if NewServerConfig().UnscopedTokenClaimsAllowed() {
		t.Fatal("allowed without a declaration")
	}
	if (*ServerConfig)(nil).UnscopedTokenClaimsAllowed() {
		t.Fatal("allowed on a nil configuration")
	}
}

func TestFreezeWarnsAboutUnscopedTokenClaims(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		calls int
		want  int
	}{
		"not declared":   {},
		"declared":       {calls: 1, want: 1},
		"declared twice": {calls: 2, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logger, out := bufferLogger(slog.LevelDebug)
			config := NewServerConfig()
			config.SetLogger(logger)
			config.AllowInMemoryFallback()
			for range tc.calls {
				config.AllowUnscopedTokenClaims()
			}
			config.Freeze()
			if config.UnscopedTokenClaimsAllowed() != (tc.calls > 0) {
				t.Fatalf("UnscopedTokenClaimsAllowed = %v", config.UnscopedTokenClaimsAllowed())
			}
			requireUnscopedWarnings(t, out.String(), tc.want)
		})
	}
}

// requireUnscopedWarnings checks that output holds want warnings about
// unscoped token claims, each naming the effect, the purpose and the remedy.
func requireUnscopedWarnings(t *testing.T, output string, want int) {
	t.Helper()
	got := 0
	for line := range strings.Lines(output) {
		if !strings.Contains(line, "AllowUnscopedTokenClaims") {
			continue
		}
		got++
		for _, part := range []string{"level=WARN", "every token carries all claims", "transition", "UserClaims", "remove AllowUnscopedTokenClaims"} {
			if !strings.Contains(line, part) {
				t.Errorf("warning %q lacks %q", line, part)
			}
		}
	}
	if got != want {
		t.Fatalf("%d warnings, want %d: %s", got, want, output)
	}
}

// TestUnscopedTokenClaimsWarningGoesToTheDefaultLogger replaces defaultLogger,
// so it must not run in parallel.
func TestUnscopedTokenClaimsWarningGoesToTheDefaultLogger(t *testing.T) {
	logger, out := bufferLogger(slog.LevelDebug)
	previous := defaultLogger
	defaultLogger = func() *slog.Logger { return logger }
	t.Cleanup(func() { defaultLogger = previous })

	config := NewServerConfig()
	config.AllowInMemoryFallback()
	config.AllowUnscopedTokenClaims()
	config.Freeze()
	requireUnscopedWarnings(t, out.String(), 1)
}

func TestAllowUnscopedTokenClaimsAfterFreezePanics(t *testing.T) {
	t.Parallel()

	config := frozenServerConfig(t)
	if text := panicText(t, config.AllowUnscopedTokenClaims); text != "AllowUnscopedTokenClaims must not be called after Freeze" {
		t.Fatalf("panic text %q", text)
	}
}

// The declaration reaches the token service the root and its scopes resolve.
func TestUnscopedTokenClaimsReachTheTokenService(t *testing.T) {
	t.Parallel()

	for name, allow := range map[string]bool{"not declared": false, "declared": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, config := newAssertionRoot(t)
			if allow {
				config.AllowUnscopedTokenClaims()
			}
			config.Freeze()
			scope := root.CreateScope()
			t.Cleanup(func() { _ = scope.Close() })
			request := &responses_models.TokenCreationRequest{
				Subject: claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithClaims([]*claims.Claim{
					claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice")),
					claims.NewClaim(claims.WithClaimType("email"), claims.WithClaimValue("alice@example.com")),
				})))),
				ValidatedRequest: &validators_models.ValidatedRequest{},
			}
			for _, provider := range []godi.Provider{root, scope} {
				token, err := godi.GetRequired[services.TokenService](provider).CreateAccessToken(context.Background(), request)
				if err != nil {
					t.Fatalf("CreateAccessToken: %v", err)
				}
				carried := false
				for _, claim := range token.Claims {
					carried = carried || claim.Type == "email"
				}
				if carried != allow {
					t.Fatalf("%T: email carried = %v, want %v", provider, carried, allow)
				}
			}
		})
	}
}
