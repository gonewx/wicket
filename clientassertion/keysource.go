// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientassertion

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gonewx/wicket/netguard"
	"github.com/gonewx/wicket/services"
)

// Principal is the party an assertion has to come from: a client, or an API
// resource, together with where its public keys are registered.
type Principal struct {
	// ID is the client_id or the API resource name.
	ID string
	// Jwks is the registered inline JWK Set document.
	Jwks string
	// JwksUri is the registered JWK Set address.
	JwksUri string
	// SigningAlgorithms, when not empty, further narrows the algorithms the
	// server accepts for this principal's assertions: the header algorithm
	// has to be in both lists. It can never add an algorithm the server does
	// not accept.
	SigningAlgorithms []string
}

// Failure categories. They are written to the log only.
const (
	reasonStructure       = "structure"
	reasonAlgorithm       = "algorithm"
	reasonKeyRegistration = "key_registration"
	reasonKeyUnavailable  = "key_unavailable"
	reasonKeyNotFound     = "key_not_found"
	reasonKeyAmbiguous    = "key_ambiguous"
	reasonSignature       = "signature"
	reasonIssuer          = "issuer"
	reasonSubject         = "subject"
	reasonAudience        = "audience"
	reasonIssuerNotListed = "issuer_not_listed"
	reasonAudienceArray   = "audience_array"
	reasonExpired         = "expired"
	reasonLifetime        = "lifetime"
	reasonNotBefore       = "not_before"
	reasonIssuedAt        = "issued_at"
	reasonIdentifier      = "identifier"
	reasonReplay          = "replay"
	reasonRegistry        = "registry_unavailable"
)

// rejection is a stateless validation failure. Its reason goes to the log,
// never into a response.
type rejection struct {
	reason string
	// signed reports that the signature had been verified: the holder of the
	// key sent the assertion.
	signed bool
}

func (r *rejection) Error() string { return "client assertion rejected" }

func reject(reason string) error { return &rejection{reason: reason} }

func rejectSigned(reason string) error { return &rejection{reason: reason, signed: true} }

// rejectionLevel is the level a rejection is logged at. Anybody can send an
// assertion the client did not sign. What the client signed is worth a
// warning, and so is a faulty registration of its keys: often nothing else
// tells why the client is refused.
func rejectionLevel(err error) slog.Level {
	var rejected *rejection
	if errors.As(err, &rejected) && (rejected.signed || rejected.reason == reasonKeyRegistration) {
		return slog.LevelWarn
	}
	return slog.LevelInfo
}

func rejectionReason(err error) string {
	var rejected *rejection
	if errors.As(err, &rejected) {
		return rejected.reason
	}
	return reasonStructure
}

// registeredKey is one public key of a JWK Set. key is nil for an entry that
// can never verify an assertion: a private or symmetric key, an unknown key
// type, or malformed key material.
type registeredKey struct {
	id        string
	use       string
	algorithm string
	curve     string
	key       any
}

// verifies reports whether the key may verify a signature made with the
// given algorithm.
func (k registeredKey) verifies(algorithm string) bool {
	if k.key == nil {
		return false
	}
	if k.use != "" && k.use != "sig" {
		return false
	}
	if k.algorithm != "" && k.algorithm != algorithm {
		return false
	}
	switch algorithm {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		public, ok := k.key.(*rsa.PublicKey)
		return ok && public.N.BitLen() >= minRsaModulusBits && public.N.BitLen() <= maxRsaModulusBits
	case "ES256":
		return k.curve == "P-256"
	case "ES384":
		return k.curve == "P-384"
	case "ES512":
		return k.curve == "P-521"
	default:
		return false
	}
}

// matchingKeys returns the registered keys that may verify a signature made
// with algorithm and, when keyId is given, carry that key id.
func matchingKeys(keys []registeredKey, algorithm string, keyId string) []any {
	var found []any
	for _, key := range keys {
		if (keyId == "" || key.id == keyId) && key.verifies(algorithm) {
			found = append(found, key.key)
		}
	}
	return found
}

// jwkMembers holds the JWK members this package reads.
type jwkMembers struct {
	KeyType   string          `json:"kty"`
	KeyId     string          `json:"kid"`
	Use       string          `json:"use"`
	Algorithm string          `json:"alg"`
	Modulus   string          `json:"n"`
	Exponent  string          `json:"e"`
	Curve     string          `json:"crv"`
	X         string          `json:"x"`
	Y         string          `json:"y"`
	Private   json.RawMessage `json:"d"`
	Symmetric json.RawMessage `json:"k"`
}

// parseKeySet reads a JWK Set document. With allowSingleKey a single JWK is
// read as a set of one. A document that is not a JWK Set, or an empty set, is
// an error; a member that cannot be read stays in the set as unusable.
func parseKeySet(document []byte, allowSingleKey bool) ([]registeredKey, error) {
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &set); err != nil {
		return nil, err
	}
	var members []json.RawMessage
	switch {
	case set.Keys != nil:
		members = *set.Keys
	case allowSingleKey:
		members = []json.RawMessage{document}
	default:
		return nil, errors.New("not a JWK Set")
	}
	if len(members) == 0 {
		return nil, errors.New("empty JWK Set")
	}
	keys := make([]registeredKey, 0, len(members))
	for _, member := range members {
		keys = append(keys, readKey(member))
	}
	return keys, nil
}

func readKey(member json.RawMessage) registeredKey {
	var jwk jwkMembers
	if err := json.Unmarshal(member, &jwk); err != nil {
		return registeredKey{}
	}
	key := registeredKey{id: jwk.KeyId, use: jwk.Use, algorithm: jwk.Algorithm}
	if len(jwk.Private) > 0 || len(jwk.Symmetric) > 0 {
		return key
	}
	switch jwk.KeyType {
	case "RSA":
		modulus, err := base64.RawURLEncoding.DecodeString(jwk.Modulus)
		if err != nil || len(modulus) == 0 {
			return key
		}
		exponent, err := base64.RawURLEncoding.DecodeString(jwk.Exponent)
		if err != nil || len(exponent) == 0 || len(exponent) > 4 {
			return key
		}
		e := new(big.Int).SetBytes(exponent).Int64()
		if e < 3 || e&1 == 0 || e > 1<<31-1 {
			return key
		}
		key.key = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(e)}
	case "EC":
		var curve elliptic.Curve
		switch jwk.Curve {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return key
		}
		x, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return key
		}
		y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil {
			return key
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return key
		}
		point := make([]byte, 0, 1+2*size)
		point = append(point, 4)
		point = append(point, x...)
		point = append(point, y...)
		public, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return key
		}
		key.curve = jwk.Curve
		key.key = public
	}
	return key
}

// jwksEntry is the cached state of one JWK Set address.
type jwksEntry struct {
	keys []registeredKey
	// fetchedAt is the time of the last successful fetch; zero when the
	// address was never fetched successfully.
	fetchedAt time.Time
	// attemptedAt is the time of the last fetch attempt.
	attemptedAt time.Time
	// inflight is the fetch in progress, shared by every caller that needs
	// this address while it runs.
	inflight *jwksFetch
}

type jwksFetch struct {
	done chan struct{}
	keys []registeredKey
	err  error
}

// KeySource supplies the registered public keys of a principal: it reads an
// inline JWK Set, or fetches the pre-registered JWK Set address and keeps the
// result in memory. The cache can be rebuilt at any time; it is the only
// state the key source holds.
type KeySource struct {
	options func() Options
	clock   services.SystemClock
	logger  *slog.Logger

	transportOnce sync.Once
	transport     http.RoundTripper

	guardedTransportOnce sync.Once
	guardedTransport     http.RoundTripper

	mu      sync.Mutex
	entries map[string]*jwksEntry
}

// NewKeySource returns a key source. options is read on every use, so a key
// source built before the feature is configured sees the final options.
func NewKeySource(options func() Options, clock services.SystemClock, logger *slog.Logger) *KeySource {
	return &KeySource{options: options, clock: clock, logger: logger, entries: make(map[string]*jwksEntry)}
}

// verificationKey returns the single public key registered for the principal
// that may verify a signature made with algorithm under keyId.
func (s *KeySource) verificationKey(ctx context.Context, principal Principal, algorithm string, keyId string) (any, error) {
	keys, err := s.registeredKeys(ctx, principal, algorithm, keyId)
	switch {
	case err != nil:
		return nil, err
	case len(keys) == 0:
		return nil, reject(reasonKeyNotFound)
	case len(keys) > 1:
		return nil, reject(reasonKeyAmbiguous)
	}
	return keys[0], nil
}

// VerificationKeys returns every public key in the JWK Set of the principal
// that may verify a signature made with algorithm: an RS, PS or ES algorithm
// the type, curve, alg and use of the key allow. When keyId is given, only
// keys with that key id are returned. The set of a JwksUri is taken from the
// cache or fetched, at the rate and within the limits that apply to client
// assertions. An algorithm no such key can have made causes no fetch.
func (s *KeySource) VerificationKeys(ctx context.Context, principal Principal, algorithm string, keyId string) ([]any, error) {
	if !slices.Contains(supportedSigningAlgorithms, algorithm) {
		return nil, nil
	}
	return s.registeredKeys(ctx, principal, algorithm, keyId)
}

func (s *KeySource) registeredKeys(ctx context.Context, principal Principal, algorithm string, keyId string) ([]any, error) {
	options := currentOptions(s.options)
	switch {
	case principal.Jwks != "" && principal.JwksUri != "":
		return nil, reject(reasonKeyRegistration)
	case principal.Jwks != "":
		keys, err := parseKeySet([]byte(principal.Jwks), false)
		if err != nil {
			return nil, reject(reasonKeyRegistration)
		}
		return matchingKeys(keys, algorithm, keyId), nil
	case principal.JwksUri != "":
		return s.fetchedKeys(ctx, options, principal, algorithm, keyId)
	default:
		return nil, reject(reasonKeyRegistration)
	}
}

func (s *KeySource) fetchedKeys(ctx context.Context, options Options, principal Principal, algorithm string, keyId string) ([]any, error) {
	address, err := url.Parse(principal.JwksUri)
	if err != nil || address.Host == "" || !(address.Scheme == "https" || (address.Scheme == "http" && options.AllowInsecureJwksUri)) {
		s.warn(principal, address, "address_not_allowed")
		return nil, reject(reasonKeyRegistration)
	}
	keys, fetched, err := s.keySet(ctx, options, principal, address, false)
	if err != nil {
		return nil, reject(reasonKeyUnavailable)
	}
	matching := matchingKeys(keys, algorithm, keyId)
	if len(matching) > 0 || fetched || keyId == "" {
		return matching, nil
	}
	// The key id is unknown to the cached set: the principal may have rotated
	// its keys, so the set is fetched once more, within the rate limit.
	keys, fetched, err = s.keySet(ctx, options, principal, address, true)
	if err != nil || !fetched {
		return nil, nil
	}
	return matchingKeys(keys, algorithm, keyId), nil
}

// keySet returns the key set of a JWK Set address and whether this call
// fetched it or shared a fetch in progress. Without refresh a cached set that
// is still within its lifetime is returned as is. Any fetch, the first one
// included, happens at most once per minimum refresh interval for an
// address; a caller that may not fetch gets the cached set when it is still
// usable and an error otherwise. A fetch is not cancelled with any caller,
// the one that started it included: each caller, that one too, waits for it
// only until its own context ends.
func (s *KeySource) keySet(ctx context.Context, options Options, principal Principal, address *url.URL, refresh bool) ([]registeredKey, bool, error) {
	uri := principal.JwksUri
	s.mu.Lock()
	now := s.clock.Now()
	entry := s.entries[uri]
	usable := entry != nil && !entry.fetchedAt.IsZero() && now.Sub(entry.fetchedAt) <= options.JwksCacheLifetime
	if usable && !refresh {
		keys := entry.keys
		s.mu.Unlock()
		return keys, false, nil
	}
	if entry != nil && entry.inflight != nil {
		fetch := entry.inflight
		s.mu.Unlock()
		select {
		case <-fetch.done:
			return fetch.keys, true, fetch.err
		case <-ctx.Done():
			return nil, true, ctx.Err()
		}
	}
	if entry != nil && now.Sub(entry.attemptedAt) < options.JwksMinRefreshInterval {
		keys := entry.keys
		s.mu.Unlock()
		if usable {
			return keys, false, nil
		}
		return nil, false, errors.New("JWK Set fetch rate limited")
	}
	if entry == nil {
		entry = &jwksEntry{}
		s.entries[uri] = entry
		s.evictLocked(entry)
	}
	entry.attemptedAt = now
	fetch := &jwksFetch{done: make(chan struct{})}
	entry.inflight = fetch
	s.mu.Unlock()

	// The fetch runs on its own: it keeps the values of ctx but not its
	// cancellation, so a caller that goes away does not fail the fetch for the
	// callers sharing it. JwksFetchTimeout still bounds it.
	go s.complete(context.WithoutCancel(ctx), options, principal, address, entry, fetch)
	select {
	case <-fetch.done:
		return fetch.keys, true, fetch.err
	case <-ctx.Done():
		return nil, true, ctx.Err()
	}
}

// complete fetches the JWK Set address for a fetch in progress, stores the
// outcome in the cache entry and hands it to every caller waiting on fetch.
func (s *KeySource) complete(ctx context.Context, options Options, principal Principal, address *url.URL, entry *jwksEntry, fetch *jwksFetch) {
	keys, category, err := s.fetch(ctx, options, address)

	s.mu.Lock()
	entry.inflight = nil
	if err == nil {
		entry.keys = keys
		entry.fetchedAt = s.clock.Now()
		fetch.keys = keys
	} else {
		fetch.err = err
	}
	s.mu.Unlock()
	if err != nil {
		s.warn(principal, address, category)
	}
	close(fetch.done)
}

// evictLocked keeps the cache within its bound by dropping the entry whose
// last successful fetch is the oldest. The entry just added and entries with
// a fetch in progress stay.
func (s *KeySource) evictLocked(added *jwksEntry) {
	for len(s.entries) > maxJwksCacheEntries {
		victim := ""
		var oldest *jwksEntry
		for uri, entry := range s.entries {
			if entry == added || entry.inflight != nil {
				continue
			}
			if oldest == nil || entry.fetchedAt.Before(oldest.fetchedAt) ||
				(entry.fetchedAt.Equal(oldest.fetchedAt) && entry.attemptedAt.Before(oldest.attemptedAt)) {
				victim, oldest = uri, entry
			}
		}
		if oldest == nil {
			return
		}
		delete(s.entries, victim)
	}
}

// fetch requests the JWK Set address once. It follows no redirect, accepts
// status 200 only and reads no more than the configured size.
func (s *KeySource) fetch(ctx context.Context, options Options, address *url.URL) ([]registeredKey, string, error) {
	ctx, cancel := context.WithTimeout(ctx, options.JwksFetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, "request", err
	}
	client := http.Client{
		Transport: s.transportFor(options),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, netguard.ErrRefusedAddress) {
			return nil, "refused_address", err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "timeout", err
		}
		return nil, "transport", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, "status", errors.New("JWK Set address did not answer 200")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, options.MaxJwksResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "timeout", err
		}
		return nil, "transport", err
	}
	if int64(len(body)) > options.MaxJwksResponseBytes {
		return nil, "too_large", errors.New("JWK Set exceeds the size limit")
	}
	keys, err := parseKeySet(body, false)
	if err != nil {
		return nil, "document", err
	}
	return keys, "", nil
}

// transportFor returns the transport of the host's client when it has one;
// otherwise the dedicated transport, which refuses non-public addresses and
// uses no proxy while RefusePrivateNetworkAddresses is set.
func (s *KeySource) transportFor(options Options) http.RoundTripper {
	if options.HTTPClient != nil && options.HTTPClient.Transport != nil {
		return options.HTTPClient.Transport
	}
	if options.RefusePrivateNetworkAddresses {
		s.guardedTransportOnce.Do(func() {
			t := netguard.NewTransport()
			t.MaxIdleConns = 16
			s.guardedTransport = t
		})
		return s.guardedTransport
	}
	s.transportOnce.Do(func() {
		s.transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	})
	return s.transport
}

// warn records a failed JWK Set fetch: who it was for, where it went (scheme
// and host only) and what kind of failure it was.
func (s *KeySource) warn(principal Principal, address *url.URL, category string) {
	if s.logger == nil {
		return
	}
	scheme, host := "", ""
	if address != nil {
		scheme, host = strings.ToLower(address.Scheme), address.Host
	}
	s.logger.Warn("JWK Set of the client could not be fetched",
		slog.String("client_id", principal.ID),
		slog.String("scheme", scheme),
		slog.String("host", host),
		slog.String("category", category))
}
