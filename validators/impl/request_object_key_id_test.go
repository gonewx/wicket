// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
)

// TestKeyIdOfARequestObject runs the validator with the registered keys and
// the wrapped one alone, which a host may use.
func TestKeyIdOfARequestObject(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	for name, key := range map[string]struct {
		algorithm jwa.SignatureAlgorithm
		key       any
	}{
		"RSA":       {jwa.RS256(), rsaKey},
		"symmetric": {jwa.HS256(), bytes.Repeat([]byte{7}, 32)},
		"EdDSA":     {jwa.EdDSA(), edKey},
	} {
		for _, registeredKeys := range []bool{true, false} {
			for kid, accepted := range map[string]bool{"k1": true, "": true, "k2": false, "K1": false} {
				title := name + "/registered keys/kid " + kid
				if !registeredKeys {
					title = name + "/wrapped alone/kid " + kid
				}
				t.Run(title, func(t *testing.T) {
					s := newRegisteredKeysScene(t, false)
					s.register(s.jwk(key.key, kidMember("k1")))
					var validator validators.JwtRequestValidator = s.validator
					if !registeredKeys {
						validator = s.inner.JwtRequestValidator
					}
					_, err := validator.Validate(&validators_contexts.JwtRequestValidationContext{
						Client: s.client, JwtTokenString: s.object(key.algorithm, key.key, kid, nil)})
					require.Equal(t, accepted, err == nil, "%v", err)
				})
			}
		}
	}
}

// TestCachedKeysServeARequestObjectWithoutAKeyId covers a client that changed
// its key: only an object with a key id makes the server look again.
func TestCachedKeysServeARequestObjectWithoutAKeyId(t *testing.T) {
	keys := ellipticKeys(t, 2)
	s := newRegisteredKeysScene(t, true)
	s.client.JwksUri = s.address
	s.published = `{"keys":[` + s.jwk(keys[0], kidMember("k1")) + `]}`
	require.NoError(t, s.validate(s.object(jwa.ES256(), keys[0], "", nil)))
	s.published = `{"keys":[` + s.jwk(keys[1], kidMember("k2")) + `]}`
	s.clock.now = s.now.Add(61 * time.Second)
	further := map[string]any{"exp": s.now.Add(5 * time.Minute).Unix()}
	require.Error(t, s.validate(s.object(jwa.ES256(), keys[1], "", further)))
	require.Equal(t, int64(1), s.requests.Load())
	require.NoError(t, s.validate(s.object(jwa.ES256(), keys[1], "k2", further)))
	require.Equal(t, int64(2), s.requests.Load())
}
