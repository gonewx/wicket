// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// A registered RSA key has at most 8192 bits.
func TestRegistrationLimitsTheRsaModulus(t *testing.T) {
	t.Parallel()

	body := func(bytesOfModulus int) string {
		modulus := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, bytesOfModulus))
		return `{"token_endpoint_auth_method":"private_key_jwt","grant_types":["client_credentials"],
			"jwks":{"keys":[{"kty":"RSA","e":"AQAB","n":"` + modulus + `"}]}}`
	}
	t.Run("8192 bits", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: allFeatures})
		requireCreated(t, f.register(t, body(1024)))
	})
	t.Run("8200 bits", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: allFeatures})
		requireRefused(t, f, f.register(t, body(1025)), "invalid_client_metadata")
	})
}
