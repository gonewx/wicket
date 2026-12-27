// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/require"
)

// Only the keys returned here are ever used, so a public key that is not among
// them cannot serve as an HMAC key.
func TestCandidateKeysFitTheAlgorithm(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key := func(raw any, alg string) jwk.Key {
		imported, err := jwk.Import(raw)
		require.NoError(t, err)
		require.NoError(t, imported.Set(jwk.KeyIDKey, "shared"))
		if alg != "" {
			require.NoError(t, imported.Set(jwk.AlgorithmKey, alg))
		}
		return imported
	}
	rsaPublic, ecPublic := key(&rsaKey.PublicKey, ""), key(&ecKey.PublicKey, "")
	rsaAsHmac, ecAsHmac := key(&rsaKey.PublicKey, "HS256"), key(&ecKey.PublicKey, "HS256")
	secret, secretWithoutAlg := key([]byte("a secret of the host, long enough"), "HS256"), key([]byte("another secret, without an algorithm"), "")
	secretAsRsa := key([]byte("a secret that claims to be an RSA key"), "RS256")

	set := jwk.NewSet()
	for _, k := range []jwk.Key{rsaAsHmac, rsaPublic, secretWithoutAlg, ecAsHmac, secret, ecPublic, secretAsRsa} {
		require.NoError(t, set.AddKey(k))
	}
	for alg, want := range map[string][]jwk.Key{
		"HS256": {secret},
		"HS384": nil,
		"RS256": {rsaPublic},
		"PS512": {rsaPublic},
		"ES256": {ecPublic},
		"ES384": nil,
		"EdDSA": nil,
		"none":  nil,
		"":      nil,
	} {
		for _, hasKid := range []bool{true, false} {
			got, err := candidateKeys(set, alg, "shared", hasKid)
			if want == nil {
				require.ErrorIs(t, err, ErrNoVerificationKey, "%s", alg)
				require.Empty(t, got, "%s", alg)
				continue
			}
			require.NoError(t, err, "%s", alg)
			require.Len(t, got, len(want), "%s", alg)
			require.Same(t, want[0], got[0], "%s", alg)
		}
	}
}
