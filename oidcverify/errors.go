// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import "errors"

var (
	ErrMalformedToken   = errors.New("oidcverify: malformed token")
	ErrInvalidAlgorithm = errors.New("oidcverify: invalid algorithm")
	ErrKeyNotFound      = errors.New("oidcverify: key not found")
	// ErrKeysUnavailable says that the provider's keys could not be fetched, or
	// that it publishes none this package can use. Nothing is known about the
	// token then, and trying again later may succeed. An error that wraps it
	// also wraps ErrKeyNotFound, so look for this one first.
	ErrKeysUnavailable  = errors.New("oidcverify: provider keys unavailable")
	ErrInvalidSignature = errors.New("oidcverify: invalid signature")
	ErrTokenExpired     = errors.New("oidcverify: token expired")
	// ErrTokenNotYetValid says that nbf or iat is in the future. An error that
	// wraps it also wraps ErrTokenExpired, so look for this one first.
	ErrTokenNotYetValid = errors.New("oidcverify: token not yet valid")
	ErrInvalidIssuer    = errors.New("oidcverify: invalid issuer")
	ErrInvalidAudience  = errors.New("oidcverify: invalid audience")
	ErrMissingNonce     = errors.New("oidcverify: missing nonce")
	ErrInvalidNonce     = errors.New("oidcverify: invalid nonce")
	ErrVerifierClosed   = errors.New("oidcverify: verifier closed")
)
