// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// publicJWK is the public key of env as a member of a JWK Set, without a kid and
// with the members of extra.
func publicJWK(t *testing.T, env *testEnv, extra map[string]any) map[string]any {
	t.Helper()
	return jwkOf(t, &env.privKey.PublicKey, extra)
}

// ecJWK is a new EC public key as a member of a JWK Set.
func ecJWK(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	return jwkOf(t, &priv.PublicKey, extra)
}

func jwkOf(t *testing.T, raw any, extra map[string]any) map[string]any {
	t.Helper()
	key, err := jwk.Import(raw)
	if err != nil {
		t.Fatalf("import key: %v", err)
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	maps.Copy(members, extra)
	return members
}

// newVerifierForKeys returns a verifier whose provider publishes keys, and the
// number of requests its endpoint has had.
func newVerifierForKeys(t *testing.T, env *testEnv, keys ...map[string]any) (Verifier, func() int) {
	t.Helper()
	if keys == nil {
		keys = []map[string]any{}
	}
	jwks := newScriptedJWKS(t, map[string]any{"keys": keys})
	v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
	synctest.Sleep(time.Second)
	jwks.expectRequests(t, 1)
	return v, jwks.requests
}

// signTokenWithHeader signs a valid token with exactly this header.
func (e *testEnv) signTokenWithHeader(t *testing.T, header string) string {
	t.Helper()
	claims, err := base64.RawURLEncoding.DecodeString(strings.Split(e.signToken(t, nil), ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	return e.signRaw(t, header, string(claims))
}

// signRaw signs payload, which need not be a claims set, with exactly this header.
func (e *testEnv) signRaw(t *testing.T, header, payload string) string {
	t.Helper()
	signed := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, e.privKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (e *testEnv) signTokenWithoutKid(t *testing.T) string {
	t.Helper()
	return e.signTokenWithHeader(t, `{"alg":"RS256"}`)
}

// A token without a kid is verified when exactly one published key can be meant.
func TestVerifyWithoutKid(t *testing.T) {
	t.Parallel()

	type members = map[string]any
	unknown := members{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"}
	brokenRSA := members{"kty": "RSA", "kid": "broken", "e": "AQAB"}
	const several, none = "JWKS has multiple usable keys", "JWKS has no usable key"

	tests := map[string]struct {
		// keys are the published keys; own is the one that signs and other
		// one that does not.
		keys func(t *testing.T, own, other *testEnv) []members
		// want is the error, wantText a part of it; nil means success.
		want     error
		wantText string
	}{
		"one key without a kid": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, nil)}
		}},
		"one key with a kid": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"kid": "a"})}
		}},
		"one key with every member": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"kid": "a", "use": "sig", "alg": "RS256", "key_ops": []string{"verify"}})}
		}},
		"beside an EC key": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{ecJWK(t, members{"kid": "ec"}), publicJWK(t, own, members{"kid": "a"})}
		}},
		"beside an encryption key": {keys: func(t *testing.T, own, other *testEnv) []members {
			return []members{publicJWK(t, other, members{"use": "enc"}), publicJWK(t, own, members{"use": "sig"})}
		}},
		"beside a key with other operations": {keys: func(t *testing.T, own, other *testEnv) []members {
			return []members{publicJWK(t, other, members{"key_ops": []string{"encrypt"}}), publicJWK(t, own, nil)}
		}},
		"beside a key of another algorithm": {keys: func(t *testing.T, own, other *testEnv) []members {
			return []members{publicJWK(t, other, members{"alg": "PS256"}), publicJWK(t, own, nil)}
		}},
		"beside keys nothing understands": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{unknown, brokenRSA, publicJWK(t, own, nil)}
		}},
		"two usable keys": {keys: func(t *testing.T, own, other *testEnv) []members {
			return []members{publicJWK(t, own, members{"kid": "a"}), publicJWK(t, other, members{"kid": "b"})}
		}, want: ErrKeyNotFound, wantText: several},
		"the same key under two kids": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"kid": "a"}), publicJWK(t, own, members{"kid": "b"})}
		}, want: ErrKeyNotFound, wantText: several},
		"only an encryption key": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"use": "enc"})}
		}, want: ErrKeyNotFound, wantText: none},
		"only a private key": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{jwkOf(t, own.privKey, nil)}
		}, want: ErrKeyNotFound, wantText: none},
		"only a PS256 key": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"alg": "PS256"})}
		}, want: ErrKeyNotFound, wantText: none},
		"no operation allowed": {keys: func(t *testing.T, own, _ *testEnv) []members {
			return []members{publicJWK(t, own, members{"key_ops": []string{}})}
		}, want: ErrKeyNotFound, wantText: none},
		"only an EC key": {keys: func(t *testing.T, _, _ *testEnv) []members {
			return []members{ecJWK(t, nil)}
		}, want: ErrKeyNotFound, wantText: none},
		"only a key nothing understands": {keys: func(*testing.T, *testEnv, *testEnv) []members {
			return []members{unknown}
		}, want: ErrKeyNotFound, wantText: none},
		"no key": {keys: func(*testing.T, *testEnv, *testEnv) []members {
			return nil
		}, want: ErrKeyNotFound, wantText: none},
		"the wrong key": {keys: func(t *testing.T, _, other *testEnv) []members {
			return []members{publicJWK(t, other, nil)}
		}, want: ErrInvalidSignature},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				v, requests := newVerifierForKeys(t, env, tc.keys(t, env, rotatedEnv(t, env, ""))...)
				for what, token := range map[string]string{
					"no kid":    env.signTokenWithoutKid(t),
					"empty kid": env.signTokenWithHeader(t, `{"alg":"RS256","kid":""}`),
				} {
					result, err := v.Verify(context.Background(), token)
					if tc.want == nil {
						if err != nil || result.Subject != testSubject {
							t.Errorf("Verify with %s = %v, %v, want success", what, result, err)
						}
						continue
					}
					if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.wantText) {
						t.Errorf("Verify with %s = %v, want %v with %q", what, err, tc.want, tc.wantText)
					}
				}
				if got := requests(); got != 1 {
					t.Errorf("JWKS requests = %d, want only that of the registration", got)
				}
			})
		})
	}
}

// A provider without kids that changes its key: a bad signature fetches nothing,
// the background refresh brings the new key.
func TestVerifyWithoutKidAfterAChangeOfKeys(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signTokenWithoutKid(t)
		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))
		if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("Verify = %v, want ErrInvalidSignature", err)
		}
		jwks.expectRequests(t, 1)

		synctest.Sleep(withdrawnAfter)
		expectVerified(t, v, token)
		jwks.expectRequests(t, 2)
	})
}

// With a kid only the key it names is used, and only for RS256.
func TestVerifyWithKidRequiresAMatchingKey(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, requests := newVerifierForKeys(t, env,
			publicJWK(t, env, map[string]any{"kid": "good"}),
			ecJWK(t, map[string]any{"kid": "ec"}),
			publicJWK(t, env, map[string]any{"kid": "ps256", "alg": "PS256"}),
			publicJWK(t, env, map[string]any{"kid": "enc", "use": "enc"}),
		)
		expectVerified(t, v, env.signTokenWithKid(t, "good", nil))
		for _, kid := range []string{"ec", "ps256", "enc"} {
			if _, err := v.Verify(context.Background(), env.signTokenWithKid(t, kid, nil)); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify with the kid of the %s key = %v, want ErrInvalidSignature", kid, err)
			}
		}
		if got := requests(); got != 1 {
			t.Errorf("JWKS requests = %d, want only that of the registration", got)
		}
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "absent", nil))
	})
}
