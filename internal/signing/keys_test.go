// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signing

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

// remoteSigner stands for a key that never leaves its module.
type remoteSigner struct {
	crypto.Signer
	public func() crypto.PublicKey
}

func (s remoteSigner) Public() crypto.PublicKey { return s.public() }

// pointerSigner may be nil inside of an interface.
type pointerSigner struct{ crypto.Signer }

// customKey is a key only a signer of the host knows.
type customKey struct{ name string }

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func rsaKeyOf(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	return must(rsa.GenerateKey(rand.Reader, bits))
}

func signerOf(key crypto.Signer) remoteSigner { return remoteSigner{Signer: key, public: key.Public} }

func answering(key crypto.Signer, public crypto.PublicKey) remoteSigner {
	return remoteSigner{Signer: key, public: func() crypto.PublicKey { return public }}
}

func jwkOf(t *testing.T, raw any) jwk.Key {
	t.Helper()
	return must(jwk.Import(raw))
}

func TestCheckSigningKey(t *testing.T) {
	t.Parallel()

	rsa1024, rsa2048, rsa3072 := rsaKeyOf(t, 1024), rsaKeyOf(t, 2048), rsaKeyOf(t, 3072)
	p224 := must(ecdsa.GenerateKey(elliptic.P224(), rand.Reader))
	p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	p521 := must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
	edPublic, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519 := must(ecdh.X25519().GenerateKey(rand.Reader))
	secret := func(bytes int) []byte { return make([]byte, bytes) }

	type check struct {
		algorithm string
		key       any
		// reason is the whole text of the refusal; empty means accepted.
		reason string
	}
	var checks []check
	accept := func(key any, algorithms ...string) {
		for _, algorithm := range algorithms {
			checks = append(checks, check{algorithm, key, ""})
		}
	}
	refuse := func(key any, reason string, algorithms ...string) {
		for _, algorithm := range algorithms {
			checks = append(checks, check{algorithm, key, strings.ReplaceAll(reason, "ALG", algorithm)})
		}
	}
	rsaAlgorithms := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
	edAlgorithms := []string{"EdDSA", "Ed25519"}

	for _, key := range []any{rsa2048, *rsa2048, rsa3072, signerOf(rsa2048), &pointerSigner{rsa2048}, jwkOf(t, rsa2048)} {
		accept(key, rsaAlgorithms...)
		refuse(key, "ALG needs a key of type EC, not RSA", "ES256", "ES384", "ES512")
		refuse(key, "ALG needs a key of type Ed25519, not RSA", edAlgorithms...)
		refuse(key, "ALG needs a key of type oct, not RSA", "HS256")
	}
	for _, key := range []any{rsa1024, *rsa1024, signerOf(rsa1024)} {
		refuse(key, "ALG needs a key of at least 2048 bits, not 1024", rsaAlgorithms...)
	}
	for _, curve := range []struct {
		algorithm, name string
		key             *ecdsa.PrivateKey
	}{{"ES256", "P-256", p256}, {"ES384", "P-384", p384}, {"ES512", "P-521", p521}, {"", "P-224", p224}} {
		forms := []any{curve.key, *curve.key, signerOf(curve.key)}
		if curve.algorithm != "" {
			forms = append(forms, jwkOf(t, curve.key))
		}
		for _, key := range forms {
			for algorithm, wanted := range map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"} {
				if algorithm == curve.algorithm {
					accept(key, algorithm)
				} else {
					refuse(key, "ALG needs a key on curve "+wanted+", not "+curve.name, algorithm)
				}
			}
			refuse(key, "ALG needs a key of type RSA, not EC", rsaAlgorithms...)
			refuse(key, "ALG needs a key of type Ed25519, not EC", edAlgorithms...)
		}
	}
	for _, key := range []any{ed, &ed, signerOf(ed), jwkOf(t, ed)} {
		accept(key, edAlgorithms...)
		refuse(key, "ALG needs a key of type RSA, not Ed25519", "RS256")
		refuse(key, "ALG needs a key of type EC, not Ed25519", "ES256")
	}
	refuse(ed[:7], "ALG needs a key of at least 256 bits, not 0", edAlgorithms...)
	refuse(jwkOf(t, x25519), "ALG needs a key of type Ed25519, not ECDH", edAlgorithms...)
	for algorithm, size := range map[string]int{"HS256": 32, "HS384": 48, "HS512": 64} {
		accept(secret(size), algorithm)
		accept(secret(size+1), algorithm)
		accept(jwkOf(t, secret(size)), algorithm)
		refuse(secret(size-1), fmt.Sprintf("ALG needs a key of at least %d bits, not %d", size*8, size*8-8), algorithm)
		refuse(secret(0), fmt.Sprintf("ALG needs a key of at least %d bits, not 0", size*8), algorithm)
	}
	refuse(secret(32), "ALG needs a key of type RSA, not oct", "RS256")

	// Nothing to sign with.
	for _, key := range []any{nil, (*rsa.PrivateKey)(nil), (*ecdsa.PrivateKey)(nil), (*ed25519.PrivateKey)(nil), (*pointerSigner)(nil), (*customKey)(nil)} {
		refuse(key, "ALG has no key", "RS256", "ES256", "EdDSA", "HS256", "CUSTOM")
	}
	refuse(rsa2048, "it has no algorithm", "")
	refuse(rsa2048, "the algorithm none does not sign", "none")

	// A public key alone.
	for _, public := range []any{&rsa2048.PublicKey, rsa2048.PublicKey, jwkOf(t, &rsa2048.PublicKey)} {
		refuse(public, "ALG has only a public key, which cannot sign", "RS256", "PS256", "ES256")
	}
	for _, public := range []any{&p256.PublicKey, p256.PublicKey, jwkOf(t, &p256.PublicKey)} {
		refuse(public, "ALG has only a public key, which cannot sign", "ES256")
	}
	for _, public := range []any{edPublic, &edPublic, jwkOf(t, edPublic)} {
		refuse(public, "ALG has only a public key, which cannot sign", edAlgorithms...)
	}

	// A signer is judged by the public key it names.
	unusable := "ALG: the signer has no usable public key: Public has to return *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey"
	for _, signer := range []any{
		answering(rsa2048, nil), answering(rsa2048, (*rsa.PublicKey)(nil)), answering(p256, (*ecdsa.PublicKey)(nil)),
		answering(p256, p256.PublicKey), answering(rsa2048, rsa2048.PublicKey), answering(ed, &edPublic),
		answering(rsa2048, rsa2048), answering(rsa2048, customKey{"public"}),
		pointerSigner{}, &pointerSigner{}, struct{ *rsa.PrivateKey }{},
	} {
		refuse(signer, unusable, "RS256", "ES256", "EdDSA")
	}
	refuse(answering(rsa2048, &p256.PublicKey), "ALG needs a key of type RSA, not EC", "RS256")

	// What the check does not know is left to the signing library.
	accept(customKey{"private"}, "RS256", "ES256", "HS256", "EdDSA", "CUSTOM")
	accept("a name", "RS256")
	accept(rsa1024, "CUSTOM", "ES256K", "RSA-OAEP")
	accept(answering(rsa2048, customKey{"public"}), "CUSTOM")

	for _, tc := range checks {
		reason := ""
		if err := CheckCredential(&tokens.SigningCredentials{Algorithm: tc.algorithm, Key: tc.key, Kid: "kid"}); err != nil {
			reason = err.Error()
		}
		if reason != tc.reason {
			t.Errorf("%s with %T: %q, want %q", tc.algorithm, tc.key, reason, tc.reason)
		}
	}
}

func TestCheckValidationKey(t *testing.T) {
	t.Parallel()

	rsa1024, rsa2048 := rsaKeyOf(t, 1024), rsaKeyOf(t, 2048)
	p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	edPublic, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519 := must(ecdh.X25519().GenerateKey(rand.Reader))
	for _, tc := range []struct {
		algorithm string
		key       any
		usable    bool
	}{
		{"RS256", &rsa2048.PublicKey, true},
		{"PS512", rsa2048.PublicKey, true},
		{"RS256", rsa2048, true},
		{"RS256", jwkOf(t, &rsa2048.PublicKey), true},
		{"RS256", jwkOf(t, rsa2048), true},
		{"ES256", &p256.PublicKey, true},
		{"ES384", p384, true},
		{"ES384", jwkOf(t, &p384.PublicKey), true},
		{"EdDSA", edPublic, true},
		{"Ed25519", ed, true},
		{"EdDSA", jwkOf(t, edPublic), true},

		{"", &rsa2048.PublicKey, false},
		{"none", &rsa2048.PublicKey, false},
		{"RSA-OAEP", &rsa2048.PublicKey, false},
		{"UNKNOWN", &rsa2048.PublicKey, false},
		{"RS256", &rsa1024.PublicKey, false},
		{"RS256", jwkOf(t, &rsa2048.PublicKey).KeyType(), false},
		{"ES256", &p384.PublicKey, false},
		{"ES256", jwkOf(t, &p384.PublicKey), false},
		{"ES256", &rsa2048.PublicKey, false},
		{"HS256", &rsa2048.PublicKey, false},
		{"EdDSA", x25519.PublicKey(), false},
		{"EdDSA", *x25519.PublicKey(), false}, // the library publishes it, although it cannot verify
		{"EdDSA", edPublic[:5], false},
		{"RS256", nil, false},
		{"RS256", (*rsa.PublicKey)(nil), false},
		{"RS256", (*rsa.PrivateKey)(nil), false},
		{"RS256", &rsa.PublicKey{}, false},
		{"ES256", (*ecdsa.PublicKey)(nil), false},
		{"ES256", &ecdsa.PublicKey{}, false},
		{"ES256", &ecdsa.PublicKey{Curve: elliptic.P256()}, false},
		{"RS256", &x509.Certificate{PublicKey: &rsa2048.PublicKey}, false},
		{"RS256", "-----BEGIN PUBLIC KEY-----", false},
		{"HS256", make([]byte, 32), false},
		{"HS256", jwkOf(t, make([]byte, 32)), false},
		{"RS256", signerOf(rsa2048), false},
		{"RS256", customKey{"public"}, false},
	} {
		err := CheckValidationKey(&models.SecurityKeyInfo{Key: tc.key, SigningAlgorithm: tc.algorithm, KeyId: "kid"})
		if (err == nil) != tc.usable {
			t.Errorf("%s with %T: %v, want usable %v", tc.algorithm, tc.key, err, tc.usable)
		}
		if err != nil && strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("the reason holds the key: %v", err)
		}
	}
}
