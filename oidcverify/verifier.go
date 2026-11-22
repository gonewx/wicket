// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/services"
)

type Verifier interface {
	Verify(ctx context.Context, idToken string) (*VerifiedToken, error)
	VerifyWithNonce(ctx context.Context, idToken, nonce string) (*VerifiedToken, error)
}

type VerifiedToken struct {
	Subject       string
	Email         string
	EmailVerified bool
	Issuer        string
	Audience      []string
}

type ProviderConfig struct {
	Issuer        string
	Issuers       []string
	JWKSURI       string
	Audience      string
	Audiences     []string
	ClockSkew     time.Duration
	NonceRequired bool
}

func (c ProviderConfig) effectiveIssuers() []string {
	if len(c.Issuers) > 0 {
		return c.Issuers
	}
	if c.Issuer != "" {
		return []string{c.Issuer}
	}
	return nil
}

func (c ProviderConfig) effectiveAudiences() []string {
	if len(c.Audiences) > 0 {
		return c.Audiences
	}
	if c.Audience != "" {
		return []string{c.Audience}
	}
	return nil
}

// Limits on forced JWKS refreshes triggered by tokens whose kid is not in the
// cached key set. Without them every unauthenticated request carrying a random
// kid would make the verifier fetch the IdP's JWKS (DW-124).
const (
	// forcedRefreshCooldown is the minimum time between two forced refreshes of
	// this verifier's JWKS URI. A kid that misses during the cooldown is
	// rejected without fetching.
	forcedRefreshCooldown = time.Minute
	// missingKidTTL is how long a kid confirmed absent by a real fetch keeps
	// being rejected without fetching. It must exceed forcedRefreshCooldown so
	// that replaying a known-bad kid never triggers a fetch on its own.
	// Trade-off: if an IdP starts signing with a new kid before its JWKS
	// publishes it (propagation race), that kid stays rejected for up to this
	// long unless the cache's own periodic refresh picks it up first.
	missingKidTTL = 2 * time.Minute
	// forcedRefreshTimeout bounds a forced refresh. The fetch is detached from
	// the caller's cancellation so that a claimed cooldown slot always issues
	// a real fetch, even if the triggering request was already cancelled.
	forcedRefreshTimeout = 10 * time.Second
	// missingKidCapacity bounds the negative cache. When it is full (after
	// pruning expired entries) new misses are simply not cached; the cooldown
	// still bounds the fetch rate.
	missingKidCapacity = 1024
)

type verifier struct {
	cache  *jwk.Cache
	config ProviderConfig
	clock  services.SystemClock

	// refreshMu guards lastForcedRefresh and missingKids. It is never held
	// across network I/O.
	refreshMu         sync.Mutex
	lastForcedRefresh time.Time
	missingKids       map[string]time.Time
}

// NewVerifier builds a Verifier for cfg. It fails at construction when no
// issuer or no audience is configured, or when any issuer/audience entry is
// blank after strings.TrimSpace, so degenerate configs such as AppleConfig("")
// and GoogleConfig() are rejected here rather than on the first Verify.
func NewVerifier(ctx context.Context, cfg ProviderConfig, clock services.SystemClock) (Verifier, error) {
	issuers := cfg.effectiveIssuers()
	audiences := cfg.effectiveAudiences()
	if len(issuers) == 0 {
		return nil, fmt.Errorf("oidcverify: at least one issuer must be configured")
	}
	if len(audiences) == 0 {
		return nil, fmt.Errorf("oidcverify: at least one audience must be configured")
	}
	// Reject blank entries at construction so a degenerate config such as
	// AppleConfig("") surfaces at startup instead of failing every Verify
	// (DW-242). Values are only checked, never rewritten.
	for i, iss := range issuers {
		if strings.TrimSpace(iss) == "" {
			return nil, fmt.Errorf("oidcverify: issuer entries must not be empty (index %d)", i)
		}
	}
	for i, aud := range audiences {
		if strings.TrimSpace(aud) == "" {
			return nil, fmt.Errorf("oidcverify: audience entries must not be empty (index %d)", i)
		}
	}

	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = 5 * time.Minute
	}

	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, err
	}

	// WaitReady(false): Register must not do synchronous network I/O. The default
	// (true) blocks until the first JWKS fetch succeeds, so with a deadline-less
	// context an unreachable network would hang the caller's construction
	// indefinitely. The initial fetch is deferred to the first Verify call.
	if err := cache.Register(ctx, cfg.JWKSURI, jwk.WithMinInterval(15*time.Minute), jwk.WithWaitReady(false)); err != nil {
		return nil, err
	}

	return &verifier{
		cache:       cache,
		config:      cfg,
		clock:       clock,
		missingKids: make(map[string]time.Time),
	}, nil
}
