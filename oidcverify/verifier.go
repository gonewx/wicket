// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/services"
)

// Verifier verifies ID tokens. The verifiers NewVerifier returns also implement
// io.Closer.
type Verifier interface {
	// Verify verifies idToken without comparing its nonce; with
	// ProviderConfig.NonceRequired it only checks that the token carries one.
	Verify(ctx context.Context, idToken string) (*VerifiedToken, error)
	// VerifyWithNonce also requires the token's nonce to equal nonce. An
	// empty nonce fails with ErrMissingNonce.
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
	// Issuer is the single accepted issuer. It is ignored, and not
	// validated, when Issuers is non-empty; set only one of the two.
	Issuer string
	// Issuers lists the accepted issuers; a token matching any of them
	// passes. When non-empty it takes precedence and Issuer is ignored
	// and not validated; set only one of the two.
	Issuers []string
	JWKSURI string
	// Audience is the single accepted audience. It is ignored, and not
	// validated, when Audiences is non-empty; set only one of the two.
	Audience string
	// Audiences lists the accepted audiences; a token must name at least one
	// of them. When non-empty it takes precedence and Audience is
	// ignored and not validated; set only one of the two.
	Audiences []string
	// TrustedAudiences lists audiences a token may name besides an accepted
	// one. Naming only these is not enough. A token that names any audience in
	// neither list is refused.
	TrustedAudiences []string
	// ClockSkew is the tolerance for exp, nbf and iat; zero means 5 minutes.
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
// kid would make the verifier fetch the IdP's JWKS (DW-124). The cooldown and
// timeout also govern the cold-start fetch made while the initial JWKS fetch
// has never succeeded (DW-374, DW-375); see loadKeySet.
const (
	// forcedRefreshCooldown is the minimum time between two forced refreshes of
	// this verifier's JWKS URI. A kid that misses during the cooldown is
	// rejected without fetching unless a forced refresh is still in flight,
	// whose result it then shares. After a failed cold-start fetch, no further
	// cold-start fetch is attempted for the same duration.
	forcedRefreshCooldown = time.Minute
	// missingKidTTL is how long a kid confirmed absent by a real fetch keeps
	// being rejected without fetching. It must exceed forcedRefreshCooldown so
	// that replaying a known-bad kid never triggers a fetch on its own.
	// Trade-off: if an IdP starts signing with a new kid before its JWKS
	// publishes it (propagation race), that kid stays rejected for up to this
	// long unless the cache's own periodic refresh picks it up first.
	missingKidTTL = 2 * time.Minute
	// forcedRefreshTimeout bounds how long a forced refresh or a cold-start
	// fetch waits for the cache's Refresh to return. It does not by itself
	// bound the underlying HTTP request, which httprc runs on its own worker
	// context; jwksHTTPTimeout does that (DW-485). The wait is detached from
	// the caller's cancellation so that a claimed cooldown slot always issues
	// a real fetch, even if the triggering request was already cancelled, and
	// so that a cancelled caller cannot fail a cold-start fetch other callers
	// are waiting on.
	forcedRefreshTimeout = 10 * time.Second
	// jwksHTTPTimeout bounds each JWKS HTTP request the cache makes, including
	// periodic background refreshes. Without it jwx's default fetch timeout
	// (30s) applies, so an IdP that accepts the connection but never responds
	// holds an httprc worker well past forcedRefreshTimeout (DW-485). It must not
	// exceed forcedRefreshTimeout, so a worker is held for at most one wait
	// window; equal values only race harmlessly between waiter and request.
	jwksHTTPTimeout = forcedRefreshTimeout
	// jwksRefreshInterval is the time from the end of one fetch of the JWKS to
	// the next background fetch, whether the first succeeded or not. The cache
	// headers of the provider do not count: a long max-age would keep a
	// withdrawn key in use for as long, and a short one would make the
	// background fetches more frequent, which new keys do not need, see
	// refreshForMissingKid.
	jwksRefreshInterval = 15 * time.Minute
	// jwksOverdueAfter is how long after it was due a background fetch counts
	// as missed, see awaitOverdueRefresh. It leaves the cache time to make the
	// fetch by itself.
	jwksOverdueAfter = time.Minute
	// jwksOverdueWait bounds how long tokens whose key is known wait for a
	// missed fetch to be made up for, from the start of that fetch. It is well
	// below the usual timeout of a request.
	jwksOverdueWait = 2 * time.Second
	// missingKidCapacity bounds the negative cache. When it is full (after
	// pruning expired entries) new misses are simply not cached; the cooldown
	// still bounds the fetch rate.
	missingKidCapacity = 1024
)

type verifier struct {
	cache  *jwk.Cache
	config ProviderConfig
	clock  services.SystemClock
	// resource is the JWKS in cache. Unlike the methods of cache, reading it
	// neither waits nor fails once the cache is shut down.
	resource *httprc.ResourceBase[jwk.Set]

	// lifetime ends when Close is called.
	lifetime  context.Context
	end       context.CancelFunc
	closeOnce sync.Once
	closeErr  error

	// refreshMu guards lastForcedRefresh, forcedRefreshFailed, missingKids,
	// sharedFetch, coldFetch and lastColdFailure. It is never held across
	// network I/O.
	refreshMu         sync.Mutex
	lastForcedRefresh time.Time
	// forcedRefreshFailed is whether the refresh lastForcedRefresh stands for
	// has ended in an error.
	forcedRefreshFailed bool
	missingKids         map[string]time.Time
	// sharedFetch is the forced refresh in flight, nil if there is none.
	// Tokens whose kid is not in the cached key set wait for it instead of
	// being rejected by the cooldown; for others see awaitOverdueRefresh.
	sharedFetch *inflight
	// coldFetch is the cold-start fetch in flight or, once one has succeeded,
	// that completed fetch; it is nil before the first cold start and after a
	// failed one. Cold-start callers wait on it (or take its set at once if it
	// has completed) instead of fetching again.
	coldFetch *inflight
	// lastColdFailure is when the most recent cold-start fetch failed; zero
	// if none failed or the last one succeeded. It is kept apart from
	// lastForcedRefresh so a successful cold start does not delay the next
	// forced refresh.
	lastColdFailure time.Time
}

// inflight is a JWKS fetch shared by concurrent callers. set and err are
// written before done is closed and only read after it is closed.
type inflight struct {
	done chan struct{}
	set  jwk.Set
	err  error
	// waitUntil is set on a fetch that makes up for an overdue background
	// refresh: until then tokens whose key is known wait for it too. It is zero
	// for every other fetch, and guarded by refreshMu.
	waitUntil time.Time
}

// NewVerifier builds a Verifier for cfg. It fails at construction when no
// issuer or no audience is configured, when any issuer/audience entry, trusted
// ones included, is blank after strings.TrimSpace, or when an entry has leading
// or trailing whitespace (which Verify's exact comparison could never match).
// Degenerate configs such
// as AppleConfig(""), AppleConfig(" web ") and GoogleConfig() are therefore
// rejected here rather than on every Verify. So are a JWKSURI that no request can
// be made to, a nil clock and a negative ClockSkew.
//
// ctx bounds the construction only: ending it later does not affect the
// verifier. The verifier keeps background goroutines that refresh the JWKS;
// a host that discards a verifier before the process ends releases them by
// closing it (verifier.(io.Closer).Close()), after which Verify fails with
// ErrVerifierClosed.
func NewVerifier(ctx context.Context, cfg ProviderConfig, clock services.SystemClock) (Verifier, error) {
	return newVerifier(ctx, cfg, clock, &http.Client{})
}

// newVerifier is NewVerifier with the client of the JWKS HTTP requests injected,
// so tests can use a short timeout and a transport of their own without mutating
// package state. A client without a timeout gets jwksHTTPTimeout.
func newVerifier(ctx context.Context, cfg ProviderConfig, clock services.SystemClock, client *http.Client) (Verifier, error) {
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
	// (DW-242), and entries with surrounding whitespace for the same reason
	// (DW-402). Values are only checked, never rewritten.
	for i, iss := range issuers {
		trimmed := strings.TrimSpace(iss)
		if trimmed == "" {
			return nil, fmt.Errorf("oidcverify: issuer entries must not be empty (index %d)", i)
		}
		if trimmed != iss {
			return nil, fmt.Errorf("oidcverify: issuer entries must not have leading or trailing whitespace (index %d)", i)
		}
	}
	for i, aud := range audiences {
		trimmed := strings.TrimSpace(aud)
		if trimmed == "" {
			return nil, fmt.Errorf("oidcverify: audience entries must not be empty (index %d)", i)
		}
		if trimmed != aud {
			return nil, fmt.Errorf("oidcverify: audience entries must not have leading or trailing whitespace (index %d)", i)
		}
	}

	for i, aud := range cfg.TrustedAudiences {
		if aud == "" || strings.TrimSpace(aud) != aud {
			return nil, fmt.Errorf("oidcverify: trusted audience entries must not be empty or have leading or trailing whitespace (index %d)", i)
		}
	}
	if err := validateJWKSURI(cfg.JWKSURI); err != nil {
		return nil, err
	}
	if clock == nil {
		return nil, errors.New("oidcverify: clock must not be nil")
	}
	if cfg.ClockSkew < 0 {
		return nil, errors.New("oidcverify: ClockSkew must not be negative")
	}

	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = 5 * time.Minute
	}

	cache, err := jwk.NewCache(context.WithoutCancel(ctx), httprc.NewClient())
	if err != nil {
		return nil, err
	}

	// WaitReady(false): Register must not do synchronous network I/O. The default
	// (true) blocks until the first JWKS fetch succeeds, so with a deadline-less
	// context an unreachable network would hang the caller's construction
	// indefinitely. The initial fetch is deferred to the first Verify call.
	//
	// The HTTP client is set per resource because jwk.Cache.Register always
	// attaches one, overriding any client given to httprc.NewClient. It keeps
	// jwx's default redirect policy and only lowers the timeout (DW-485).
	bounded := *client
	if bounded.Timeout == 0 {
		bounded.Timeout = jwksHTTPTimeout
	}
	httpClient := jwk.WrapHTTPClientDefaults(&bounded)
	if err := cache.Register(ctx, cfg.JWKSURI,
		jwk.WithConstantInterval(jwksRefreshInterval),
		jwk.WithWaitReady(false),
		jwk.WithHTTPClient(httpClient),
		// RFC 7517 section 5: a key of an unknown type stays in the set as a
		// placeholder that verifies nothing instead of spoiling the whole set.
		jwk.WithStrictKeySetParsing(false),
	); err != nil {
		_ = shutdown(cache)
		return nil, newJWKSError(err, cfg.JWKSURI)
	}

	resource, err := cache.LookupResource(ctx, cfg.JWKSURI)
	if err != nil {
		_ = shutdown(cache)
		return nil, newJWKSError(err, cfg.JWKSURI)
	}

	lifetime, end := context.WithCancel(context.Background())

	return &verifier{
		cache:       cache,
		config:      cfg,
		clock:       clock,
		resource:    resource,
		missingKids: make(map[string]time.Time),
		lifetime:    lifetime,
		end:         end,
	}, nil
}

// validateJWKSURI refuses addresses no request can be made to. A host may have
// taught http.DefaultTransport further schemes, so those are left alone. An
// address without a host name, only a port, means this machine. The errors leave
// the address out, since it may carry credentials.
func validateJWKSURI(uri string) error {
	parsed, err := url.Parse(uri)
	if err != nil {
		return errors.New("oidcverify: JWKSURI is not a valid URL")
	}
	if parsed.Scheme == "" {
		return errors.New("oidcverify: JWKSURI must be an absolute URL such as https://idp.example.com/jwks")
	}
	if (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host == "" {
		return errors.New("oidcverify: JWKSURI has no host")
	}
	return nil
}

// Close stops the background refresh of the JWKS. Calls to Verify under way
// and later ones fail. It may be called more than once.
func (v *verifier) Close() error {
	v.closeOnce.Do(func() {
		v.end()
		v.closeErr = shutdown(v.cache)
	})
	return v.closeErr
}

func shutdown(cache *jwk.Cache) error {
	ctx, cancel := context.WithTimeout(context.Background(), forcedRefreshTimeout)
	defer cancel()
	return cache.Shutdown(ctx)
}
