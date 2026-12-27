// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package publickey turns a registered validation key into the public JWK the
// server publishes in its key set document and verifies its own tokens with, so
// that both sides name a key by the same key id.
package publickey

import (
	"errors"
	"reflect"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/models"
)

// ErrSymmetric reports a symmetric key, which has no public form.
var ErrSymmetric = errors.New("a symmetric key has no public key")

var errNoKey = errors.New("there is no key")

// JWK returns the public key of info, without any private member even when
// info holds a private key. Its key id is info.KeyId or, when that is empty,
// the RFC 7638 thumbprint. The algorithm is left to the caller. Of a jwk.Key
// only the key itself is taken, none of its other members.
func JWK(info *models.SecurityKeyInfo) (jwk.Key, error) {
	raw := info.Key
	if v := reflect.ValueOf(raw); !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil() {
		return nil, errNoKey
	}
	if wrapped, ok := raw.(jwk.Key); ok {
		if err := jwk.Export(wrapped, &raw); err != nil {
			return nil, err
		}
	}
	key, err := jwk.Import(raw)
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
