// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

func (v *verifier) Verify(ctx context.Context, idToken string) (*VerifiedToken, error) {
	return v.verify(ctx, idToken, "")
}

func (v *verifier) VerifyWithNonce(ctx context.Context, idToken, nonce string) (*VerifiedToken, error) {
	return v.verify(ctx, idToken, nonce)
}

func (v *verifier) verify(ctx context.Context, idToken, nonce string) (*VerifiedToken, error) {
	msg, err := jws.Parse([]byte(idToken))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedToken, err)
	}

	sigs := msg.Signatures()
	if len(sigs) == 0 {
		return nil, ErrMalformedToken
	}

	alg, ok := sigs[0].ProtectedHeaders().Algorithm()
	if !ok || alg.String() != jwa.RS256().String() {
		algStr := "none"
		if ok {
			algStr = alg.String()
		}
		return nil, fmt.Errorf("%w: got %s", ErrInvalidAlgorithm, algStr)
	}

	kid, _ := sigs[0].ProtectedHeaders().KeyID()

	set, err := v.resolveKeySet(ctx, kid)
	if err != nil {
		return nil, err
	}

	token, err := jwt.Parse([]byte(idToken),
		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithClock(v.clock),
		jwt.WithAcceptableSkew(v.config.ClockSkew),
		jwt.WithTruncation(time.Second),
	)
	if err != nil {
		return nil, mapParseError(err)
	}

	iss, _ := token.Issuer()
	if !containsStr(v.config.effectiveIssuers(), iss) {
		return nil, fmt.Errorf("%w: got %q", ErrInvalidIssuer, iss)
	}

	aud, _ := token.Audience()
	if !hasIntersection(aud, v.config.effectiveAudiences()) {
		return nil, fmt.Errorf("%w: got %v", ErrInvalidAudience, aud)
	}

	if v.config.NonceRequired || nonce != "" {
		var tokenNonce string
		if err := token.Get("nonce", &tokenNonce); err != nil || tokenNonce == "" {
			return nil, ErrMissingNonce
		}
		if nonce != "" && tokenNonce != nonce {
			return nil, fmt.Errorf("%w: expected %q", ErrInvalidNonce, nonce)
		}
	}

	return projectToken(token)
}

func (v *verifier) resolveKeySet(ctx context.Context, kid string) (jwk.Set, error) {
	set, refreshed, err := v.loadKeySet(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}

	if kid != "" {
		if _, found := set.LookupKeyID(kid); found {
			return set, nil
		}
		return v.refreshForMissingKid(ctx, kid, refreshed)
	}

	if set.Len() == 1 {
		return set, nil
	}
	return nil, fmt.Errorf("%w: no kid in token and JWKS has multiple keys", ErrKeyNotFound)
}

// refreshForMissingKid handles a kid absent from the cached key set. A forced
// refresh bypasses the cache's minimum interval, so it is rate limited: a kid
// recently confirmed absent is rejected from the negative cache, and at most
// one forced refresh per forcedRefreshCooldown is attempted. justRefreshed
// reports that loadKeySet fetched the set during this call, which counts as
// the forced refresh.
func (v *verifier) refreshForMissingKid(ctx context.Context, kid string, justRefreshed bool) (jwk.Set, error) {
	now := v.clock.Now()

	v.refreshMu.Lock()
	if justRefreshed {
		v.lastForcedRefresh = now
		v.recordMissingKidLocked(kid, now)
		v.refreshMu.Unlock()
		return nil, fmt.Errorf("%w: kid %q", ErrKeyNotFound, kid)
	}
	if seen, ok := v.missingKids[kid]; ok {
		if now.Before(seen.Add(missingKidTTL)) {
			v.refreshMu.Unlock()
			return nil, fmt.Errorf("%w: kid %q (recently confirmed absent)", ErrKeyNotFound, kid)
		}
		delete(v.missingKids, kid)
	}
	if !v.lastForcedRefresh.IsZero() && now.Before(v.lastForcedRefresh.Add(forcedRefreshCooldown)) {
		v.refreshMu.Unlock()
		return nil, fmt.Errorf("%w: kid %q (JWKS refresh cooling down)", ErrKeyNotFound, kid)
	}
	// Claim the cooldown before fetching so concurrent misses do not fan out,
	// and keep it even if the fetch fails so a failing IdP is not hammered.
	v.lastForcedRefresh = now
	v.refreshMu.Unlock()

	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forcedRefreshTimeout)
	defer cancel()
	set, err := v.cache.Refresh(refreshCtx, v.config.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	if _, found := set.LookupKeyID(kid); !found {
		v.refreshMu.Lock()
		v.recordMissingKidLocked(kid, now)
		v.refreshMu.Unlock()
		return nil, fmt.Errorf("%w: kid %q", ErrKeyNotFound, kid)
	}
	return set, nil
}

// recordMissingKidLocked adds kid to the negative cache. Expired entries are
// pruned first; if the cache is still full the kid is not recorded. Callers
// must hold refreshMu.
func (v *verifier) recordMissingKidLocked(kid string, now time.Time) {
	for k, seen := range v.missingKids {
		if !now.Before(seen.Add(missingKidTTL)) {
			delete(v.missingKids, k)
		}
	}
	if _, ok := v.missingKids[kid]; !ok && len(v.missingKids) >= missingKidCapacity {
		return
	}
	v.missingKids[kid] = now
}

// loadKeySet returns the cached JWKS, performing the initial fetch if it has
// not happened yet. Registration defers that fetch (see NewVerifier), so the
// first Lookup after construction finds an unpopulated resource and reports it
// as not ready; a Refresh fetches it synchronously under the caller's context.
// refreshed reports whether that synchronous fetch happened.
func (v *verifier) loadKeySet(ctx context.Context) (set jwk.Set, refreshed bool, err error) {
	set, err = v.cache.Lookup(ctx, v.config.JWKSURI)
	if err == nil {
		return set, false, nil
	}
	set, err = v.cache.Refresh(ctx, v.config.JWKSURI)
	return set, true, err
}

func mapParseError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, `"exp"`), strings.Contains(msg, `"nbf"`), strings.Contains(msg, `"iat"`):
		return fmt.Errorf("%w: %v", ErrTokenExpired, err)
	case strings.Contains(msg, `"iss"`):
		return fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
	case strings.Contains(msg, `"aud"`):
		return fmt.Errorf("%w: %v", ErrInvalidAudience, err)
	default:
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
}

func projectToken(token jwt.Token) (*VerifiedToken, error) {
	sub, _ := token.Subject()
	if sub == "" {
		return nil, ErrMalformedToken
	}
	iss, _ := token.Issuer()
	aud, _ := token.Audience()

	vt := &VerifiedToken{
		Subject:  sub,
		Issuer:   iss,
		Audience: aud,
	}

	var email string
	if err := token.Get("email", &email); err == nil {
		vt.Email = email
	}

	var emailVerified any
	if err := token.Get("email_verified", &emailVerified); err == nil {
		vt.EmailVerified = parseEmailVerified(emailVerified)
	}

	return vt, nil
}

// parseEmailVerified interprets the email_verified claim by its decoded type.
// Providers emit it as a JSON boolean, the string "true"/"false", or (rarely)
// the number 1/0; only boolean true, the string "true" and the number 1 count
// as verified.
func parseEmailVerified(raw any) bool {
	switch val := raw.(type) {
	case bool:
		return val
	case string:
		return val == "true"
	case float64:
		return val == 1
	case json.Number:
		n, err := val.Float64()
		return err == nil && n == 1
	default:
		return false
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func hasIntersection(a, b []string) bool {
	for _, va := range a {
		for _, vb := range b {
			if va == vb {
				return true
			}
		}
	}
	return false
}
