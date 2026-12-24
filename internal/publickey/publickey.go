// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package publickey turns a registered validation key into the public JWK the
// server publishes in its key set document and verifies its own tokens with, so
// that both sides name a key by the same key id.
package publickey

import (
	"errors"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/models"
)

// ErrSymmetric reports a symmetric key, which has no public form.
var ErrSymmetric = errors.New("a symmetric key has no public key")

// JWK returns the public key of info, without any private member even when
// info holds a private key. Its key id is info.KeyId or, when that is empty,
// the RFC 7638 thumbprint. The algorithm is left to the caller.
func JWK(info *models.SecurityKeyInfo) (jwk.Key, error) {
	key, err := jwk.Import(info.Key)
	if err != nil {
		return nil, err
	}
	if _, ok := key.(jwk.SymmetricKey); ok {
		return nil, ErrSymmetric
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, err
	}
	if info.KeyId != "" {
		err = public.Set(jwk.KeyIDKey, info.KeyId)
	} else {
		err = jwk.AssignKeyID(public)
	}
	if err != nil {
		return nil, err
	}
	return public, nil
}
