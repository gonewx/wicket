// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
)

// credentialBytes is the number of random bytes of every value the endpoint
// issues: client identifiers, client secrets and registration access tokens.
const credentialBytes = 32

// newCredential returns a fresh random value of credentialBytes bytes from
// the cryptographic random source, base64url encoded without padding.
func newCredential() (string, error) {
	buffer := make([]byte, credentialBytes)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// RegistrationAccessTokenDigest returns the digest under which the
// registration access token of a client is stored: the SHA-256 of the
// token, base64url encoded without padding. The token itself is never
// stored.
func RegistrationAccessTokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
