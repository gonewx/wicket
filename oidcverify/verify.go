// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket/internal/joseheader"
)

func (v *verifier) Verify(ctx context.Context, idToken string) (*VerifiedToken, error) {
	return v.verify(ctx, idToken, "")
}

func (v *verifier) VerifyWithNonce(ctx context.Context, idToken, nonce string) (*VerifiedToken, error) {
	if nonce == "" {
		return nil, fmt.Errorf("%w: the expected nonce is empty", ErrMissingNonce)
	}
	return v.verify(ctx, idToken, nonce)
}

func (v *verifier) verify(ctx context.Context, idToken, nonce string) (*VerifiedToken, error) {
	if v.lifetime.Err() != nil {
		return nil, ErrVerifierClosed
	}

	msg, err := jws.Parse([]byte(idToken), jws.WithCompact())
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

	// RFC 7515 section 4.1.11: crit names extensions the recipient has to
	// support, and none is supported here.
	critical, err := joseheader.HasCrit(idToken)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformedToken, err)
	}
	if critical {
		return nil, fmt.Errorf("%w: crit header parameter not supported", ErrMalformedToken)
	}
	if typ, _ := sigs[0].ProtectedHeaders().Type(); isOtherTokenType(typ) {
		return nil, fmt.Errorf("%w: a token of type %q is not an ID token", ErrMalformedToken, typ)
	}

	kid, _ := sigs[0].ProtectedHeaders().KeyID()

	set, err := v.resolveKeySet(ctx, kid)
	if err != nil {
		// Closing makes a fetch fail and so starts a cooldown, on which another
		// caller then may fail in turn.
		if v.lifetime.Err() != nil && ctx.Err() == nil {
			return nil, ErrVerifierClosed
		}
		return nil, err
	}

	payload, err := jws.Verify([]byte(idToken), jws.WithCompact(),
		jws.WithKeySet(set, jws.WithInferAlgorithmFromKey(true), jws.WithRequireKid(kid != "")))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}

	token := jwt.New()
	if err := json.Unmarshal(payload, token); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedToken, err)
	}
	if err := jwt.Validate(token,
		jwt.WithClock(v.clock),
		jwt.WithAcceptableSkew(v.config.ClockSkew),
		jwt.WithTruncation(time.Second),
	); err != nil {
		return nil, mapValidationError(err)
	}
	if isLogoutToken(token) {
		return nil, fmt.Errorf("%w: a logout token is not an ID token", ErrMalformedToken)
	}

	// jwx validates exp and iat only when they are present.
	if _, ok := token.Expiration(); !ok {
		return nil, fmt.Errorf("%w: no exp claim", ErrMalformedToken)
	}
	if _, ok := token.IssuedAt(); !ok {
		return nil, fmt.Errorf("%w: no iat claim", ErrMalformedToken)
	}

	iss, _ := token.Issuer()
	if !containsStr(v.config.effectiveIssuers(), iss) {
		return nil, fmt.Errorf("%w: got %q", ErrInvalidIssuer, iss)
	}

	aud, _ := token.Audience()
	accepted := v.config.effectiveAudiences()
	if !hasIntersection(aud, accepted) {
		return nil, fmt.Errorf("%w: got %v", ErrInvalidAudience, aud)
	}
	// OpenID Connect Core section 3.1.3.7: additional audiences must be trusted.
	for _, a := range aud {
		if !containsStr(accepted, a) && !containsStr(v.config.TrustedAudiences, a) {
			return nil, fmt.Errorf("%w: %q is not a trusted audience", ErrInvalidAudience, a)
		}
	}

	if v.config.NonceRequired || nonce != "" {
		var tokenNonce string
		if err := token.Get("nonce", &tokenNonce); err != nil || tokenNonce == "" {
			return nil, ErrMissingNonce
		}
		if nonce != "" && tokenNonce != nonce {
			return nil, ErrInvalidNonce
		}
	}

	return projectToken(token)
}

// isOtherTokenType reports whether typ names a kind of JWT other than an ID
// token. A "+jwt" type stands for one particular kind (RFC 8725 section 3.11);
// some providers mark their ID tokens id_token+jwt. Other values say nothing
// about the kind.
func isOtherTokenType(typ string) bool {
	typ = strings.TrimPrefix(strings.ToLower(typ), "application/")
	return strings.HasSuffix(typ, "+jwt") && typ != "id_token+jwt"
}

const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// isLogoutToken recognizes a logout token that does not state its type, which
// OpenID Connect Back-Channel Logout only recommends.
func isLogoutToken(token jwt.Token) bool {
	var events map[string]any
	if err := token.Get("events", &events); err != nil {
		return false
	}
	_, ok := events[backchannelLogoutEvent]
	return ok
}

func (v *verifier) resolveKeySet(ctx context.Context, kid string) (jwk.Set, error) {
	set, refreshed, err := v.loadKeySet(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}

	if kid != "" {
		if _, found := set.LookupKeyID(kid); found {
			return set, nil
		}
		return v.refreshForMissingKid(ctx, kid, refreshed)
	}

	return onlyUsableKey(set)
}

// onlyUsableKey returns a set of the one key in set that can verify RS256. A
// token without a kid does not say which key signed it, so with several such
// keys it is refused. OpenID Connect Core section 10.1 asks for a kid as soon as
// the set has several keys of any kind; keys that cannot verify RS256 are left
// out of the count on purpose, since they cannot be mistaken for the right one.
func onlyUsableKey(set jwk.Set) (jwk.Set, error) {
	var only jwk.Key
	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok || !verifiesRS256(key) {
			continue
		}
		if only != nil {
			return nil, fmt.Errorf("%w: no kid in token and JWKS has multiple usable keys", ErrKeyNotFound)
		}
		only = key
	}
	if only == nil {
		return nil, fmt.Errorf("%w: %w: no kid in token and JWKS has no usable key", ErrKeyNotFound, ErrKeysUnavailable)
	}
	single := jwk.NewSet()
	if err := single.AddKey(only); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}
	return single, nil
}

// keyMissing is the error for a kid that is not in the current key set. If the
// set has no usable key at all, the fault is the provider's and not the token's.
func (v *verifier) keyMissing(kid, detail string) error {
	set := v.resource.Resource()
	for i := range set.Len() {
		if key, ok := set.Key(i); ok && verifiesRS256(key) {
			return fmt.Errorf("%w: kid %q%s", ErrKeyNotFound, kid, detail)
		}
	}
	return fmt.Errorf("%w: %w: JWKS has no usable key: kid %q%s", ErrKeyNotFound, ErrKeysUnavailable, kid, detail)
}

// verifiesRS256 reports whether key is an RSA public key whose use, key_ops and
// alg, where present, allow verifying RS256 (RFC 7517 section 4).
func verifiesRS256(key jwk.Key) bool {
	if _, ok := key.(jwk.RSAPublicKey); !ok {
		return false
	}
	// A private key has all methods of a public one.
	if _, private := key.(jwk.RSAPrivateKey); private {
		return false
	}
	if use, ok := key.KeyUsage(); ok && use != jwk.ForSignature.String() {
		return false
	}
	if ops, ok := key.KeyOps(); ok && !slices.Contains(ops, jwk.KeyOpVerify) {
		return false
	}
	alg, ok := key.Algorithm()
	return !ok || alg.String() == jwa.RS256().String()
}

// refreshForMissingKid handles a kid absent from the cached key set. A forced
// refresh does not wait for the cache's interval, so it is rate limited: a kid
// recently confirmed absent is rejected from the negative cache, and at most
// one forced refresh per forcedRefreshCooldown is attempted. Callers that arrive
// while one is in flight share its result. justRefreshed reports that
// loadKeySet fetched the set during this call, which counts as the forced
// refresh.
func (v *verifier) refreshForMissingKid(ctx context.Context, kid string, justRefreshed bool) (jwk.Set, error) {
	now := v.clock.Now()

	v.refreshMu.Lock()
	if justRefreshed {
		v.lastForcedRefresh = now
		v.recordMissingKidLocked(kid, now)
		v.refreshMu.Unlock()
		return nil, v.keyMissing(kid, "")
	}
	if seen, ok := v.missingKids[kid]; ok {
		if now.Before(seen.Add(missingKidTTL)) {
			v.refreshMu.Unlock()
			return nil, v.keyMissing(kid, " (recently confirmed absent)")
		}
		delete(v.missingKids, kid)
	}
	f := v.sharedFetch
	if f == nil {
		if v.coolingDownLocked(now) {
			failed := v.forcedRefreshFailed
			v.refreshMu.Unlock()
			// A refresh may have ended since the caller read the set.
			set := v.resource.Resource()
			if _, found := set.LookupKeyID(kid); found {
				return set, nil
			}
			if failed {
				return nil, fmt.Errorf("%w: %w: kid %q (JWKS refresh failed recently, cooling down)", ErrKeyNotFound, ErrKeysUnavailable, kid)
			}
			return nil, v.keyMissing(kid, " (JWKS refresh cooling down)")
		}
		f = v.startSharedFetchLocked(ctx, kid, now)
	}
	v.refreshMu.Unlock()

	set, err := v.wait(ctx, f)
	if errors.Is(err, ErrVerifierClosed) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}
	if _, found := set.LookupKeyID(kid); !found {
		return nil, v.keyMissing(kid, "")
	}
	return set, nil
}

// coolingDownLocked reports whether the last forced refresh was too recent for
// another one. Callers must hold refreshMu.
func (v *verifier) coolingDownLocked(now time.Time) bool {
	return coolingDown(v.lastForcedRefresh, now)
}

// coolingDown reports whether less than forcedRefreshCooldown has passed from
// last to now; a zero last means never. The monotonic clock decides, which
// setting the clock does not affect, but it may stand still while the process is
// suspended, so the cooldown ends by the wall clock too. Times of a host without
// a monotonic reading that go back by a cooldown or more end it as well, or it
// would last until the clock has caught up.
func coolingDown(last, now time.Time) bool {
	return !last.IsZero() && now.Sub(last).Abs() < forcedRefreshCooldown &&
		now.Round(0).Sub(last.Round(0)) < forcedRefreshCooldown
}

// startSharedFetchLocked starts the forced refresh that callers share, detached
// from the cancellation of ctx. It claims the cooldown first and keeps it even
// if the fetch fails, so a failing IdP is not hammered. missing, if not empty, is
// the kid the refresh is made for; it is recorded as absent when the fetched set
// lacks it. The kids of callers that join later are not: their key may have been published
// after the response. Callers must hold refreshMu.
func (v *verifier) startSharedFetchLocked(ctx context.Context, missing string, now time.Time) *inflight {
	f := &inflight{done: make(chan struct{})}
	v.sharedFetch = f
	v.lastForcedRefresh = now
	go func() {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forcedRefreshTimeout)
		defer cancel()
		defer context.AfterFunc(v.lifetime, cancel)()
		f.set, f.err = v.refresh(fetchCtx)

		v.refreshMu.Lock()
		if f.err == nil && missing != "" {
			if _, found := f.set.LookupKeyID(missing); !found {
				v.recordMissingKidLocked(missing, now)
			}
		}
		v.forcedRefreshFailed = f.err != nil
		v.sharedFetch = nil
		v.refreshMu.Unlock()
		close(f.done)
	}()
	return f
}

// refresh fetches the JWKS and returns it. Every fetch the verifier makes itself
// goes through here, because it runs in a goroutine of its own, where a panic
// ends the process.
func (v *verifier) refresh(ctx context.Context) (set jwk.Set, err error) {
	defer v.recoverFromClosedCache(&set, &err)
	set, err = v.cache.Refresh(ctx, v.config.JWKSURI)
	if err != nil {
		return nil, newJWKSError(err, v.config.JWKSURI)
	}
	return set, nil
}

// jwksError is an error about the JWKS whose text leaves out the user information
// and the query of every address in it, which may be secret. The errors it wraps
// still have them.
type jwksError struct {
	err  error
	text string
}

func (e *jwksError) Error() string { return e.text }

func (e *jwksError) Unwrap() error { return e.err }

// newJWKSError wraps err, which concerns the JWKS at uri.
func newJWKSError(err error, uri string) error {
	if urlErr := (*url.Error)(nil); errors.As(err, &urlErr) {
		// This one names the address after redirects. net/http puts *** for the
		// password and unescapes the user name, after which the address may no
		// longer be one that can be parsed.
		address := urlErr.URL
		if user, rest, ok := strings.Cut(address, ":***@"); ok {
			address = addressStart.FindString(user) + rest
		}
		text := fmt.Sprintf("%s %q: %s", urlErr.Op, bareAddress(address), bareAddresses(fmt.Sprint(urlErr.Err), uri, urlErr.URL))
		return &jwksError{err: err, text: text}
	}
	return &jwksError{err: err, text: bareAddresses(err.Error(), uri)}
}

const hiddenText = "..."

var (
	quotedText      = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	unquotedAddress = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"]*`)
	// addressStart is what precedes the authority of an address. An http address
	// may lack one slash or both.
	addressStart = regexp.MustCompile(`^(?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//|(?i:https?):/?)`)
	// An address that was escaped as a whole ends up in the path of another one,
	// where its separators may be escaped more than once.
	atSign     = regexp.MustCompile(`@|%(?:25)*40`)
	colon      = regexp.MustCompile(`:|%(?:25)*3[Aa]`)
	queryStart = regexp.MustCompile(`%(?:25)*(?:3[Ff]|23)`)
)

// bareAddresses replaces the addresses in text by their bareAddress: those of
// known, however they are written, and any other that is quoted or has no space.
// Of an address that had to be hidden in part, no other quoted piece stays, such
// as what url.Parse took for its port.
func bareAddresses(text string, known ...string) string {
	hidden := slices.Clone(known)
	for _, quoted := range quotedText.FindAllString(text, -1) {
		if address, err := strconv.Unquote(quoted); err == nil {
			hidden = append(hidden, address)
		}
	}
	hidden = slices.DeleteFunc(hidden, func(address string) bool {
		return !strings.Contains(bareAddress(address), hiddenText)
	})

	for _, address := range known {
		// The query on its own finds an address whose user information was
		// changed, as net/http does to a password.
		if parsed, err := url.Parse(address); err == nil && parsed.RawQuery != "" {
			known = append(known, parsed.String(), "?"+parsed.RawQuery)
		}
	}
	for _, address := range known {
		bare := bareAddress(address)
		quoted := strconv.Quote(address)
		text = strings.ReplaceAll(text, quoted, strconv.Quote(bare))
		text = strings.ReplaceAll(text, quoted[1:len(quoted)-1], bare)
		text = strings.ReplaceAll(text, address, bare)
	}
	text = quotedText.ReplaceAllStringFunc(text, func(quoted string) string {
		address, err := strconv.Unquote(quoted)
		if err != nil {
			return strconv.Quote(hiddenText)
		}
		bare := bareAddress(address)
		if bare == address && slices.ContainsFunc(hidden, func(whole string) bool { return strings.Contains(whole, address) }) {
			bare = hiddenText
		}
		return strconv.Quote(bare)
	})
	return unquotedAddress.ReplaceAllStringFunc(text, func(address string) string {
		// Punctuation after the address belongs to the sentence.
		trimmed := strings.TrimRight(address, ":,;.")
		if strings.HasSuffix(address, hiddenText) {
			trimmed = address
		}
		return bareAddress(trimmed) + address[len(trimmed):]
	})
}

// bareAddress returns address without user information, query and fragment. Only
// the start is left of an address that cannot be parsed or has an at sign but no
// place for user information: it may be that a slash was forgotten or a separator
// in the password not escaped. For the same reason the path is hidden up to an at
// sign in it. What is written where the host belongs always stays.
func bareAddress(address string) string {
	start := addressStart.FindString(address)
	if _, err := url.Parse(address); err != nil {
		return start + hiddenText
	}
	rest, after := address[len(start):], ""
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest, after = rest[:i], rest[i:]
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if !strings.HasSuffix(start, "//") && atSign.MatchString(rest+after) ||
		authority == "" && atSign.MatchString(path+after) {
		return start + hiddenText
	}

	if signs := atSign.FindAllStringIndex(path, -1); signs != nil {
		// A segment may begin with an at sign, as in /@tenant.
		if last := signs[len(signs)-1][0]; last > 1 {
			path = "/" + hiddenText + path[last:]
		}
	} else if colon.MatchString(path) && atSign.MatchString(after) {
		path = "/" + hiddenText
	}
	if i := queryStart.FindStringIndex(path); i != nil {
		path = path[:i[0]]
	}
	return start + authority[strings.LastIndexByte(authority, '@')+1:] + path
}

// recoverFromClosedCache, when deferred, turns the panic of a cache that is
// closed during a request into ErrVerifierClosed: the cache then may answer with
// a nil resource and no error, on which jwk.Cache.LookupResource fails its type
// assertion. Any other panic goes on, also after Close, and so does this one
// while the verifier is open, since then it has another cause.
func (v *verifier) recoverFromClosedCache(set *jwk.Set, err *error) {
	if v.lifetime.Err() == nil {
		return
	}
	r := recover()
	if r == nil {
		return
	}
	if _, ok := r.(*runtime.TypeAssertionError); !ok {
		panic(r)
	}
	*set, *err = nil, ErrVerifierClosed
}

// wait returns the result of f, or an error as soon as the caller's context ends
// or the verifier is closed. Only a failure of f itself is ErrKeysUnavailable.
func (v *verifier) wait(ctx context.Context, f *inflight) (jwk.Set, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-v.lifetime.Done():
		return nil, ErrVerifierClosed
	case <-f.done:
		if f.err != nil && v.lifetime.Err() != nil {
			return nil, ErrVerifierClosed
		}
		if f.err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, f.err)
		}
		return f.set, nil
	}
}

// awaitOverdueRefresh gives an overdue background refresh a moment to be made up
// for: timers stand still while a process is suspended, and keys may have been
// withdrawn meanwhile. It waits for no other fetch, and for this one no longer
// than waitUntil, so a provider that does not answer cannot hold up tokens whose
// key is known. It fails only when ctx ends or the verifier is closed.
func (v *verifier) awaitOverdueRefresh(ctx context.Context) error {
	v.refreshMu.Lock()
	f := v.sharedFetch
	if f == nil && v.overdue() {
		if now := v.clock.Now(); !v.coolingDownLocked(now) {
			f = v.startSharedFetchLocked(ctx, "", now)
			f.waitUntil = time.Now().Add(jwksOverdueWait)
		}
	}
	var waitUntil time.Time
	if f != nil {
		waitUntil = f.waitUntil
	}
	v.refreshMu.Unlock()
	if waitUntil.IsZero() {
		return nil
	}

	limit := time.Until(waitUntil)
	if deadline, ok := ctx.Deadline(); ok {
		// Leave the caller time to use the result.
		limit = min(limit, time.Until(deadline)/2)
	}
	if limit <= 0 {
		return nil
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-f.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-v.lifetime.Done():
		return ErrVerifierClosed
	}
}

// overdue reports whether the background refresh should have run a while ago. It
// compares without the monotonic reading, which may leave out the time a process
// was suspended. The due time comes from the cache, which does not use v.clock.
func (v *verifier) overdue() bool {
	next := v.resource.Next()
	// The cache sets the due time to the Unix epoch while it fetches.
	if next.Unix() <= 0 {
		return false
	}
	return time.Now().Round(0).After(next.Round(0).Add(jwksOverdueAfter))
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
// resource may still be empty at the first Verify; loadKeySet then makes a cold-start fetch itself. refreshed
// reports whether a cold-start fetch supplied the returned set.
//
// The cold-start fetch is rate limited so that an IdP outage at startup does
// not turn every request into a JWKS fetch (DW-374): concurrent callers share
// one fetch in flight, and after a failed fetch no new one starts within
// forcedRefreshCooldown. The fetch runs detached from the caller's
// cancellation under forcedRefreshTimeout (DW-375); a caller whose context
// ends returns early while the fetch completes and populates the cache.
//
// The resource is always read first, so a background fetch that succeeds during
// the failure cooldown takes effect immediately. It is read directly and not
// through cache, which cannot be asked safely while it is being closed, see
// recoverFromClosedCache.
func (v *verifier) loadKeySet(ctx context.Context) (set jwk.Set, refreshed bool, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, ctxErr
	}
	if v.lifetime.Err() != nil {
		return nil, false, ErrVerifierClosed
	}
	if v.resource.Resource() != nil {
		if err := v.awaitOverdueRefresh(ctx); err != nil {
			return nil, false, err
		}
		// Read again: the wait may have brought a newer key set.
		return v.resource.Resource(), false, nil
	}

	v.refreshMu.Lock()
	f := v.coldFetch
	if f == nil {
		now := v.clock.Now()
		if coolingDown(v.lastColdFailure, now) {
			v.refreshMu.Unlock()
			return nil, false, fmt.Errorf("%w: initial JWKS fetch failed recently, cold-start fetch cooling down", ErrKeysUnavailable)
		}
		f = &inflight{done: make(chan struct{})}
		v.coldFetch = f
		go v.runColdFetch(ctx, f)
	}
	v.refreshMu.Unlock()

	set, err = v.wait(ctx, f)
	return set, err == nil, err
}

// runColdFetch performs the cold-start fetch f, detached from ctx's
// cancellation, then publishes its result; a failure frees the slot and
// starts the cold-start cooldown.
func (v *verifier) runColdFetch(ctx context.Context, f *inflight) {
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forcedRefreshTimeout)
	defer cancel()
	defer context.AfterFunc(v.lifetime, cancel)()
	f.set, f.err = v.refresh(fetchCtx)

	// On success the completed fetch stays in coldFetch, so a caller that found
	// no key set just before the fetch finished takes its set instead of
	// starting a redundant fetch. Only a failed fetch frees the slot.
	v.refreshMu.Lock()
	if f.err != nil {
		v.coldFetch = nil
		v.lastColdFailure = v.clock.Now()
	} else {
		v.lastColdFailure = time.Time{}
	}
	v.refreshMu.Unlock()
	close(f.done)
}

// mapValidationError classifies an error of jwt.Validate, which checks only the
// time claims here.
func mapValidationError(err error) error {
	switch {
	case errors.Is(err, jwt.TokenExpiredError()):
		return fmt.Errorf("%w: %v", ErrTokenExpired, err)
	case errors.Is(err, jwt.TokenNotYetValidError()), errors.Is(err, jwt.InvalidIssuedAtError()):
		return fmt.Errorf("%w: %w: %v", ErrTokenNotYetValid, ErrTokenExpired, err)
	default:
		return fmt.Errorf("%w: %v", ErrMalformedToken, err)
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
