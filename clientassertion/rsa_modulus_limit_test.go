// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientassertion

import (
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"testing"
)

// RSA keys above 8192 bits are never used: verifying with a key of a size the
// client picks would let a small request cost the server seconds.
func TestRsaKeysAboveTheModulusLimitDoNotVerify(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		bits int
		want bool
	}{
		"8192 bits": {bits: 8192, want: true},
		"8193 bits": {bits: 8193, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			modulus := new(big.Int).SetBit(big.NewInt(1), tc.bits-1, 1)
			key := testKey{private: &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: modulus, E: 65537}}}
			member, err := json.Marshal(key.jwk(t))
			if err != nil {
				t.Fatal(err)
			}
			for _, algorithm := range []string{"RS256", "PS256"} {
				if got := readKey(member).verifies(algorithm); got != tc.want {
					t.Fatalf("verifies(%s) = %v, want %v", algorithm, got, tc.want)
				}
			}
		})
	}
}
