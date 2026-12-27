// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth/jwt"
)

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func newECKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

// keyWith returns the key with the given parameters, given as pairs.
func keyWith(t *testing.T, raw any, parameters ...any) jwk.Key {
	t.Helper()
	key, err := jwk.Import(raw)
	require.NoError(t, err)
	for i := 0; i < len(parameters); i += 2 {
		require.NoError(t, key.Set(parameters[i].(string), parameters[i+1]))
	}
	return key
}

// rawToken assembles a token of any header; sign may be nil.
func rawToken(t *testing.T, header string, sign func(input []byte) []byte) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"iss": testIssuer, "aud": testAudience, "sub": testSubject, "exp": time.Now().Add(time.Hour).Unix()})
	require.NoError(t, err)
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	var signature []byte
	if sign != nil {
		signature = sign([]byte(input))
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func hmacWith(newHash func() hash.Hash, secret []byte) func([]byte) []byte {
	return func(input []byte) []byte {
		mac := hmac.New(newHash, secret)
		mac.Write(input)
		return mac.Sum(nil)
	}
}

func parametersWith(t *testing.T, keys ...jwk.Key) *jwt.TokenValidationParameters {
	return &jwt.TokenValidationParameters{
		ValidIssuer:         testIssuer,
		ValidAudience:       testAudience,
		Keys:                keySet(t, keys...),
		RequireSignedTokens: true,
		ValidateLifetime:    true,
	}
}

func TestKeysFitTokens(t *testing.T) {
	t.Parallel()
	const kid, alg, use, ops = jwk.KeyIDKey, jwk.AlgorithmKey, jwk.KeyUsageKey, jwk.KeyOpsKey
	rsaKey, otherRSA := newRSAKey(t), newRSAKey(t)
	p256, p384, p521 := newECKey(t, elliptic.P256()), newECKey(t, elliptic.P384()), newECKey(t, elliptic.P521())
	edPublic, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	agreement, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	secret := []byte(strings.Repeat("s", 64))
	named := map[string]any{"typ": "at+jwt", "kid": "k1"}
	unnamed := map[string]any{"typ": "at+jwt"}

	type scene struct {
		alg    jwa.SignatureAlgorithm
		signer any
		header map[string]any
		keys   []jwk.Key
		valid  []string
		want   error
	}
	scenes := map[string]scene{
		"key type and alg agree":               {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", alg, "RS256")}, nil, nil},
		"key without alg, token without kid":   {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1")}, nil, nil},
		"nothing but the key":                  {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, nil, nil},
		"several keys, token without kid":      {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &p256.PublicKey, kid, "a"), keyWith(t, &otherRSA.PublicKey, kid, "b"), keyWith(t, &rsaKey.PublicKey, kid, "c")}, nil, nil},
		"several keys share a kid":             {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &otherRSA.PublicKey, kid, "k1", alg, "RS256"), keyWith(t, &rsaKey.PublicKey, kid, "k1", alg, "RS256")}, nil, nil},
		"keys of two types share a kid":        {jwa.ES256(), p256, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1"), keyWith(t, &p256.PublicKey, kid, "k1")}, nil, nil},
		"use is sig":                           {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", use, "sig")}, nil, nil},
		"use is empty":                         {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", use, "")}, nil, nil},
		"use is enc":                           {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", use, "enc")}, nil, jwt.ErrNoVerificationKey},
		"use is enc although alg fits":         {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", use, "enc", alg, "RS256")}, nil, jwt.ErrNoVerificationKey},
		"key_ops with verify":                  {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", ops, []string{"encrypt", "verify"})}, nil, nil},
		"key_ops without verify":               {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", ops, []string{"encrypt"})}, nil, jwt.ErrNoVerificationKey},
		"key_ops without verify, with alg":     {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", ops, []string{"encrypt"}, alg, "RS256")}, nil, nil},
		"another kid, no fallback":             {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k2")}, nil, jwt.ErrNoVerificationKey},
		"another kid with alg, no fallback":    {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k2", alg, "RS256")}, nil, jwt.ErrNoVerificationKey},
		"key without kid, no fallback":         {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, nil, jwt.ErrNoVerificationKey},
		"fallback beside the named key":        {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &otherRSA.PublicKey, kid, "k1"), keyWith(t, &rsaKey.PublicKey, kid, "k2"), keyWith(t, &rsaKey.PublicKey)}, nil, jws.VerificationError()},
		"empty kid is a kid":                   {jwa.RS256(), rsaKey, map[string]any{"typ": "at+jwt", "kid": ""}, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1")}, nil, jwt.ErrNoVerificationKey},
		"alg of the key differs":               {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", alg, "RS512")}, nil, jwt.ErrNoVerificationKey},
		"alg of the key is for encryption":     {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", alg, "RSA-OAEP")}, nil, jwt.ErrNoVerificationKey},
		"alg of the key contradicts its type":  {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1", alg, "HS256")}, nil, jwt.ErrNoVerificationKey},
		"alg of the key contradicts its curve": {jwa.ES256(), p256, named, []jwk.Key{keyWith(t, &p384.PublicKey, kid, "k1", alg, "ES256")}, nil, jwt.ErrNoVerificationKey},
		"another curve":                        {jwa.ES256(), p256, unnamed, []jwk.Key{keyWith(t, &p384.PublicKey), keyWith(t, &p521.PublicKey)}, nil, jwt.ErrNoVerificationKey},
		"key for key agreement":                {jwa.EdDSA(), edKey, unnamed, []jwk.Key{keyWith(t, agreement.PublicKey())}, nil, jwt.ErrNoVerificationKey},
		"EdDSA key, Ed25519 token":             {jwa.EdDSAEd25519(), edKey, named, []jwk.Key{keyWith(t, edPublic, kid, "k1", alg, "EdDSA")}, nil, jwt.ErrNoVerificationKey},
		"no keys":                              {jwa.RS256(), rsaKey, unnamed, nil, nil, jwt.ErrNoVerificationKey},
		"another key of the same type":         {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &otherRSA.PublicKey)}, nil, jws.VerificationError()},

		"ValidAlgorithms lists the algorithm":     {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{"ES256", "RS256"}, nil},
		"ValidAlgorithms does not list it":        {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{"ES256"}, jwt.ErrTokenAlgorithmNotAccepted},
		"ValidAlgorithms does not widen a key":    {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey, alg, "RS512")}, []string{"RS256"}, jwt.ErrNoVerificationKey},
		"ValidAlgorithms does not add an alg":     {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret)}, []string{"HS256"}, jwt.ErrNoVerificationKey},
		"ValidAlgorithms excludes symmetric keys": {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret, alg, "HS256"), keyWith(t, &rsaKey.PublicKey)}, []string{"RS256"}, jwt.ErrTokenAlgorithmNotAccepted},
		"ValidAlgorithms holds none":              {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{"RS256", "none"}, jwt.ErrInvalidValidAlgorithms},
		"ValidAlgorithms holds ES256K":            {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{"RS256", "ES256K"}, jwt.ErrInvalidValidAlgorithms},
		"ValidAlgorithms in another case":         {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{"rs256"}, jwt.ErrInvalidValidAlgorithms},
		"ValidAlgorithms holds an empty name":     {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey)}, []string{""}, jwt.ErrInvalidValidAlgorithms},

		"symmetric key":                              {jwa.HS256(), secret, named, []jwk.Key{keyWith(t, secret, kid, "k1", alg, "HS256")}, nil, nil},
		"symmetric key, token without kid":           {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret, kid, "k1", alg, "HS256")}, nil, nil},
		"symmetric key without kid":                  {jwa.HS384(), secret, unnamed, []jwk.Key{keyWith(t, secret, alg, "HS384")}, nil, nil},
		"symmetric key next to an RSA key":           {jwa.HS512(), secret, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey), keyWith(t, secret, alg, "HS512")}, nil, nil},
		"symmetric key next to an EC key":            {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret, alg, "HS256"), keyWith(t, &p256.PublicKey)}, nil, nil},
		"symmetric and RSA key share a kid":          {jwa.HS256(), secret, named, []jwk.Key{keyWith(t, &rsaKey.PublicKey, kid, "k1"), keyWith(t, secret, kid, "k1", alg, "HS256")}, nil, nil},
		"RSA token next to a symmetric key":          {jwa.RS256(), rsaKey, unnamed, []jwk.Key{keyWith(t, secret, alg, "HS256"), keyWith(t, &rsaKey.PublicKey)}, nil, nil},
		"symmetric key without alg":                  {jwa.HS256(), secret, named, []jwk.Key{keyWith(t, secret, kid, "k1")}, nil, jwt.ErrNoVerificationKey},
		"symmetric key without alg, no kid":          {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret)}, nil, jwt.ErrNoVerificationKey},
		"symmetric key without alg, with an RSA key": {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, &rsaKey.PublicKey), keyWith(t, secret)}, nil, jwt.ErrNoVerificationKey},
		"symmetric key of another HS algorithm":      {jwa.HS256(), secret, unnamed, []jwk.Key{keyWith(t, secret, alg, "HS512")}, nil, jwt.ErrNoVerificationKey},
		"symmetric key with alg RS256":               {jwa.RS256(), rsaKey, named, []jwk.Key{keyWith(t, secret, kid, "k1", alg, "RS256")}, nil, jwt.ErrNoVerificationKey},
	}
	for name, tc := range map[string]struct {
		alg            jwa.SignatureAlgorithm
		signer, public any
	}{
		"RS256":   {jwa.RS256(), rsaKey, &rsaKey.PublicKey},
		"RS384":   {jwa.RS384(), rsaKey, &rsaKey.PublicKey},
		"RS512":   {jwa.RS512(), rsaKey, &rsaKey.PublicKey},
		"PS256":   {jwa.PS256(), rsaKey, &rsaKey.PublicKey},
		"PS384":   {jwa.PS384(), rsaKey, &rsaKey.PublicKey},
		"PS512":   {jwa.PS512(), rsaKey, &rsaKey.PublicKey},
		"ES256":   {jwa.ES256(), p256, &p256.PublicKey},
		"ES384":   {jwa.ES384(), p384, &p384.PublicKey},
		"ES512":   {jwa.ES512(), p521, &p521.PublicKey},
		"EdDSA":   {jwa.EdDSA(), edKey, edPublic},
		"Ed25519": {jwa.EdDSAEd25519(), edKey, edPublic},
	} {
		scenes[name+" inferred from the key"] = scene{tc.alg, tc.signer, named, []jwk.Key{keyWith(t, tc.public, kid, "k1")}, nil, nil}
		scenes[name+" named by the key"] = scene{tc.alg, tc.signer, named, []jwk.Key{keyWith(t, tc.public, kid, "k1", alg, name)}, nil, nil}
		scenes[name+" listed"] = scene{tc.alg, tc.signer, unnamed, []jwk.Key{keyWith(t, tc.public)}, []string{name}, nil}
	}
	for name, tc := range scenes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			parameters := parametersWith(t, tc.keys...)
			parameters.ValidAlgorithms = tc.valid
			err := validate(signCompact(t, tc.alg, tc.signer, tc.header, nil), parameters)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
			if tc.want == jwt.ErrInvalidValidAlgorithms {
				require.ErrorContains(t, err, fmt.Sprintf("%q", tc.valid[len(tc.valid)-1]))
			}
			if tc.want == jws.VerificationError() {
				return
			}
			require.NotErrorIs(t, err, jws.VerificationError(), "no key is tried")

			opts := newTestOptions(t, keySet(t, tc.keys...), func(o *jwt.Options) {
				o.IncludeBearerChallenge = true
				o.TokenValidationParameters.ValidAlgorithms = tc.valid
			})
			response := challengeOnce(t, opts, "Bearer "+signCompact(t, tc.alg, tc.signer, tc.header, nil))
			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Equal(t, []string{`Bearer error="invalid_token"`}, response.Header().Values("WWW-Authenticate"), "nothing about the keys")
		})
	}
}

func TestTokensWithoutAUsableAlgorithm(t *testing.T) {
	t.Parallel()
	rsaKey, secret := newRSAKey(t), []byte(strings.Repeat("s", 64))
	parameters := parametersWith(t, keyWith(t, &rsaKey.PublicKey), keyWith(t, secret, jwk.AlgorithmKey, "HS256"))
	for name, token := range map[string]string{
		"none":         rawToken(t, `{"alg":"none","typ":"at+jwt"}`, nil),
		"none, signed": rawToken(t, `{"alg":"none","typ":"at+jwt"}`, hmacWith(sha256.New, secret)),
		"no alg":       rawToken(t, `{"typ":"at+jwt"}`, hmacWith(sha256.New, secret)),
	} {
		require.ErrorIs(t, validate(token, parameters), jwt.ErrTokenAlgorithmNotAccepted, name)
	}
	// The parser does not know these names, so it refuses the header.
	for _, alg := range []string{"None", "hs256", "HS1", ""} {
		require.Error(t, validate(rawToken(t, `{"typ":"at+jwt","alg":"`+alg+`"}`, hmacWith(sha256.New, secret)), parameters), alg)
	}
	missing := &jwt.TokenValidationParameters{RequireSignedTokens: true, ValidateLifetime: true}
	require.ErrorIs(t, validate(signCompact(t, jwa.RS256(), rsaKey, nil, nil), missing), jwt.ErrNoVerificationKey, "Keys is nil")

	// Without signature checks no algorithm is looked at.
	unsigned := parametersWith(t)
	unsigned.RequireSignedTokens = false
	unsigned.ValidAlgorithms = []string{"none", "RS256"}
	require.NoError(t, validate(rawToken(t, `{"alg":"none","typ":"at+jwt"}`, nil), unsigned))
}

// Whatever a public key looks like as bytes, it never verifies an HMAC.
func TestPublicKeysNeverVerifyAnHMAC(t *testing.T) {
	t.Parallel()
	rsaKey, ecKey, hostSecret := newRSAKey(t), newECKey(t, elliptic.P256()), []byte(strings.Repeat("s", 64))
	encodings := func(public any) map[string][]byte {
		der, err := x509.MarshalPKIXPublicKey(public)
		require.NoError(t, err)
		asJSON, err := json.Marshal(keyWith(t, public))
		require.NoError(t, err)
		text := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		return map[string][]byte{"PEM": text, "PEM without the last line break": bytes.TrimSpace(text), "DER": der, "JWK": asJSON, "nothing": {}}
	}
	rsaEncodings, ecEncodings := encodings(&rsaKey.PublicKey), encodings(&ecKey.PublicKey)
	rsaEncodings["modulus"] = rsaKey.N.Bytes()
	rsaEncodings["PKCS #1"] = x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)

	for keyName, source := range map[string]struct {
		public    any
		encodings map[string][]byte
	}{
		"RSA": {&rsaKey.PublicKey, rsaEncodings},
		"EC":  {&ecKey.PublicKey, ecEncodings},
	} {
		for _, keyKid := range []bool{true, false} {
			kid := func(parameters ...any) []any {
				if keyKid {
					parameters = append(parameters, jwk.KeyIDKey, "k1")
				}
				return parameters
			}
			public := keyWith(t, source.public, kid()...)
			asHmac := keyWith(t, source.public, kid(jwk.AlgorithmKey, "HS256")...)
			secret := keyWith(t, hostSecret, kid(jwk.AlgorithmKey, "HS256")...)
			secretWithoutAlg := keyWith(t, hostSecret, kid()...)
			asSecret := keyWith(t, source.encodings["PEM"], kid()...)
			for setName, set := range map[string]struct {
				keys []jwk.Key
				// secret is set when a symmetric key may be tried.
				secret bool
			}{
				"public key alone":            {[]jwk.Key{public}, false},
				"secret first":                {[]jwk.Key{secret, public}, true},
				"secret last":                 {[]jwk.Key{public, secret}, true},
				"secret without alg":          {[]jwk.Key{public, secretWithoutAlg}, false},
				"key claims HS256":            {[]jwk.Key{asHmac}, false},
				"key claims HS256, secret":    {[]jwk.Key{asHmac, secret}, true},
				"PEM text as a symmetric key": {[]jwk.Key{asSecret, public}, false},
			} {
				for _, tokenKid := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s %s keyKid=%v tokenKid=%v", keyName, setName, keyKid, tokenKid), func(t *testing.T) {
						t.Parallel()
						parameters := parametersWith(t, set.keys...)
						header := `{"typ":"at+jwt","alg":"%s"}`
						if tokenKid {
							header = `{"typ":"at+jwt","kid":"k1","alg":"%s"}`
						}
						for encoding, bytes := range source.encodings {
							for alg, newHash := range map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New} {
								err := validate(rawToken(t, fmt.Sprintf(header, alg), hmacWith(newHash, bytes)), parameters)
								want := jwt.ErrNoVerificationKey
								if set.secret && alg == "HS256" && (keyKid || !tokenKid) {
									want = jws.VerificationError()
								}
								require.ErrorIs(t, err, want, "%s with %s", alg, encoding)
							}
						}
						require.ErrorIs(t, validate(rawToken(t, fmt.Sprintf(header, "none"), nil), parameters), jwt.ErrTokenAlgorithmNotAccepted)
					})
				}
			}
		}
	}
}

func TestNumberOfKeysTried(t *testing.T) {
	t.Parallel()
	signer := newECKey(t, elliptic.P256())
	others := func(n int, curve elliptic.Curve) []jwk.Key {
		keys := make([]jwk.Key, n)
		for i := range keys {
			keys[i] = keyWith(t, &newECKey(t, curve).PublicKey, jwk.KeyIDKey, fmt.Sprintf("other-%d", i))
		}
		return keys
	}
	right := keyWith(t, &signer.PublicKey, jwk.KeyIDKey, "k1")
	unnamed := signCompact(t, jwa.ES256(), signer, nil, nil)
	named := signCompact(t, jwa.ES256(), signer, map[string]any{"kid": "k1"}, nil)

	require.NoError(t, validate(unnamed, parametersWith(t, append(others(9, elliptic.P256()), right)...)), "10 keys")
	eleven := parametersWith(t, append([]jwk.Key{right}, others(10, elliptic.P256())...)...)
	err := validate(unnamed, eleven)
	require.ErrorIs(t, err, jwt.ErrTooManyVerificationKeys, "11 keys, the right one first")
	require.NotErrorIs(t, err, jws.VerificationError())
	require.NoError(t, validate(named, eleven), "a kid")
	require.NoError(t, validate(unnamed, parametersWith(t, append(others(15, elliptic.P384()), right)...)), "keys that do not fit")

	shared := []jwk.Key{right}
	for _, key := range others(10, elliptic.P256()) {
		require.NoError(t, key.Set(jwk.KeyIDKey, "k1"))
		shared = append(shared, key)
	}
	require.ErrorIs(t, validate(named, parametersWith(t, shared...)), jwt.ErrTooManyVerificationKeys, "11 keys of the same kid")
}

// shrinkingSet is a key set that was replaced by a shorter one after its
// length was read.
type shrinkingSet struct{ shorterSet }

// shorterSet is an alias because jwk.Set has a method named Set.
type shorterSet = jwk.Set

func (s shrinkingSet) Len() int { return s.shorterSet.Len() + 3 }

func TestKeySetShrinksWhileItIsRead(t *testing.T) {
	t.Parallel()
	signer := newECKey(t, elliptic.P256())
	parameters := parametersWith(t)
	parameters.Keys = shrinkingSet{keySet(t, keyWith(t, &signer.PublicKey, jwk.KeyIDKey, "k1"))}
	require.NoError(t, validate(signCompact(t, jwa.ES256(), signer, nil, nil), parameters))
	require.NoError(t, validate(signCompact(t, jwa.ES256(), signer, map[string]any{"kid": "k1"}, nil), parameters))
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCachedKeySetFollowsTheIssuer(t *testing.T) {
	t.Parallel()
	before, after := newECKey(t, elliptic.P256()), newECKey(t, elliptic.P256())
	var published atomic.Pointer[ecdsa.PublicKey]
	published.Store(&before.PublicKey)
	publish := roundTripper(func(r *http.Request) (*http.Response, error) {
		body, err := json.Marshal(keySet(t, keyWith(t, published.Load())))
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, err
	})
	synctest.Test(t, func(t *testing.T) {
		const location = "https://issuer.example/keys"
		cache, err := jwk.NewCache(t.Context(), httprc.NewClient())
		require.NoError(t, err)
		require.NoError(t, cache.Register(t.Context(), location, jwk.WithHTTPClient(&http.Client{Transport: publish}),
			jwk.WithMinInterval(time.Second), jwk.WithMaxInterval(time.Second)))
		keys, err := cache.CachedSet(location)
		require.NoError(t, err)
		parameters := parametersWith(t)
		parameters.Keys = keys

		require.NoError(t, validate(signCompact(t, jwa.ES256(), before, nil, nil), parameters))
		require.Error(t, validate(signCompact(t, jwa.ES256(), after, nil, nil), parameters))
		published.Store(&after.PublicKey)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		require.NoError(t, validate(signCompact(t, jwa.ES256(), after, nil, nil), parameters))
		require.Error(t, validate(signCompact(t, jwa.ES256(), before, nil, nil), parameters))
	})
}

// Tokens bound to a proof key or a certificate stay usable, and only with
// their binding, however sparse the key set and the token header are.
func TestBoundTokensWithSparseKeys(t *testing.T) {
	t.Parallel()
	ecKey, secret := newECKey(t, elliptic.P256()), []byte(strings.Repeat("s", 64))
	bound, other := bindingCertificate(t, "bound"), bindingCertificate(t, "other")
	const kid, alg = jwk.KeyIDKey, jwk.AlgorithmKey
	named := map[string]any{"typ": "at+jwt", "kid": "k1"}
	unnamed := map[string]any{"typ": "at+jwt"}
	for name, tc := range map[string]struct {
		alg    jwa.SignatureAlgorithm
		signer any
		header map[string]any
		key    jwk.Key
	}{
		"ES256, key without alg":    {jwa.ES256(), ecKey, named, keyWith(t, &ecKey.PublicKey, kid, "k1")},
		"ES256, token without kid":  {jwa.ES256(), ecKey, unnamed, keyWith(t, &ecKey.PublicKey, kid, "k1", alg, "ES256")},
		"ES256, key without kid":    {jwa.ES256(), ecKey, unnamed, keyWith(t, &ecKey.PublicKey, alg, "ES256")},
		"ES256, key without either": {jwa.ES256(), ecKey, unnamed, keyWith(t, &ecKey.PublicKey)},
		"HS256, token without kid":  {jwa.HS256(), secret, unnamed, keyWith(t, secret, kid, "k1", alg, "HS256")},
		"HS256, key without kid":    {jwa.HS256(), secret, unnamed, keyWith(t, secret, alg, "HS256")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newDPoPScene(t, sceneConfig{configure: func(o *jwt.Options) {
				o.TokenValidationParameters.Keys = keySet(t, tc.key)
			}})
			token := signCompact(t, tc.alg, tc.signer, tc.header, map[string]any{
				"cnf": s.bound(),
				"exp": s.clock.Now().Add(30 * time.Minute).Unix(),
			})
			require.Equal(t, http.StatusOK, s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, nil)).status)
			require.Equal(t, http.StatusUnauthorized, s.get(t, "Bearer "+token).status)
			require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPTokenBinding, "presented as a bearer token")
			stranger := newProofSigner(t)
			require.Equal(t, http.StatusUnauthorized, s.get(t, "DPoP "+token, s.proof(t, stranger, token, nil)).status)
			require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPTokenBinding, "proof of another key")

			token = signCompact(t, tc.alg, tc.signer, tc.header, map[string]any{"cnf": map[string]any{"x5t#S256": thumbprintOf(bound)}})
			for _, presented := range []struct {
				certificates fixedCertificates
				status       int
			}{
				{fixedCertificates{bound}, http.StatusOK},
				{fixedCertificates{other}, http.StatusUnauthorized},
				{nil, http.StatusUnauthorized},
			} {
				var failure error
				opts := newTestOptions(t, keySet(t, tc.key), func(o *jwt.Options) { o.CertificateBindingSource = presented.certificates })
				require.Equal(t, presented.status, serve(t, opts, "Bearer "+token, failureRecorder(&failure)).Code)
				if presented.status != http.StatusOK {
					require.ErrorIs(t, failure, jwt.ErrCertificateBindingMismatch)
				}
			}
		})
	}
}
