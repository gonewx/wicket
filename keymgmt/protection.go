// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/gonewx/wicket/dp"
)

// protectionFormatV1 tags private material protected by the current scheme. It
// is written into Record.Format and lets a later scheme coexist with records
// written under this one.
const protectionFormatV1 = "keymgmt.protected.v1"

// protectionPurpose scopes the derived data protector.
const protectionPurpose = "keymgmt.key-material"

// keyProtector protects and recovers private key material through the host data
// protection seam. Without a provider no key can be created or signed with. The
// texts of provider errors and the values of provider panics may hold key
// material, so neither leaves this type.
type keyProtector struct {
	provider  dp.DataProtectionProvider
	protector dp.DataProtector
}

func newKeyProtector(provider dp.DataProtectionProvider) *keyProtector {
	if provider == nil {
		return &keyProtector{}
	}
	return &keyProtector{provider: provider, protector: provider.Create(protectionPurpose)}
}

// check reports whether the provider works and does more than encode.
func (p *keyProtector) check() error { return CheckProtection(p.provider) }

// seal writes the protected private key into record. It then recovers the key
// from the protected form and matches it with the public key of the record, so
// a provider that cannot return the whole key fails here with
// ErrProtectorUnavailable, and so does one that leaves the data unchanged.
func (p *keyProtector) seal(record *Record, privateDER []byte) error {
	sealed, err := protectWith(p.protector, privateDER)
	if err != nil || bytes.Equal(sealed, privateDER) {
		return ErrProtectorUnavailable
	}
	record.ProtectedPrivateMaterial = sealed
	record.Format = protectionFormatV1
	if _, err := p.open(record); err != nil {
		return ErrProtectorUnavailable
	}
	return nil
}

// open recovers the private key of a record and checks that it fits the
// algorithm and the public key of the record.
func (p *keyProtector) open(r *Record) (crypto.Signer, error) {
	if r.Format != protectionFormatV1 {
		return nil, fmt.Errorf("%w: unknown protection format", ErrConfiguration)
	}
	plain, err := unprotectWith(p.protector, r.ProtectedPrivateMaterial)
	if err != nil {
		return nil, err
	}
	signer, err := recoverPrivateKey(r.Algorithm, plain)
	if err != nil {
		return nil, err
	}
	if !matchesPublic(signer, r.PublicMaterial) {
		return nil, fmt.Errorf("%w: private and public key do not match", ErrConfiguration)
	}
	return signer, nil
}

// matchesPublic reports whether a private key belongs to PKIX public material.
func matchesPublic(private any, publicDER []byte) bool {
	signer, ok := private.(crypto.Signer)
	if !ok {
		return false
	}
	stored, err := recoverPublicKey(publicDER)
	if err != nil {
		return false
	}
	public, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(stored)
}

func protectWith(p dp.DataProtector, data []byte) (sealed []byte, err error) {
	if p == nil {
		return nil, ErrProtectorUnavailable
	}
	defer func() {
		if recover() != nil {
			sealed, err = nil, ErrProtectorUnavailable
		}
	}()
	return bytes.Clone(p.Protect(bytes.Clone(data))), nil
}

func unprotectWith(p dp.DataProtector, sealed []byte) (data []byte, err error) {
	if p == nil {
		return nil, ErrProtectorUnavailable
	}
	defer func() {
		if recover() != nil {
			data, err = nil, ErrProtectorUnavailable
		}
	}()
	data, err = p.Unprotect(bytes.Clone(sealed))
	if err != nil {
		return nil, ErrProtectorUnavailable
	}
	return data, nil
}

// CheckProtection tries a data protection provider with random data. It returns
// ErrProtectorUnavailable when the provider does not return what it was given,
// and ErrProtectionReversible when the protected form contains the data in the
// clear, in hexadecimal or in base64, alone or inside a larger text, so that
// anyone who reads it can recover the data without a key.
//
// Passing the check does not prove that the provider encrypts well: a fixed
// key, a constant XOR, compression or nested encodings are not recognised.
func CheckProtection(provider dp.DataProtectionProvider) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrProtectorUnavailable
		}
	}()
	if provider == nil {
		return ErrProtectorUnavailable
	}
	protector := provider.Create(protectionPurpose)
	probe := make([]byte, 33)
	if _, err := rand.Read(probe); err != nil {
		return ErrProtectorUnavailable
	}
	sealed, err := protectWith(protector, probe)
	if err != nil {
		return err
	}
	recovered, err := unprotectWith(protector, sealed)
	if err != nil || !bytes.Equal(recovered, probe) {
		return ErrProtectorUnavailable
	}
	encoded := hex.EncodeToString(probe)
	fragments := [][]byte{probe, []byte(encoded), bytes.ToUpper([]byte(encoded))}
	// Base64 maps groups of three bytes. Data that follows a prefix may start
	// at any place in a group, and one of these three starts then opens one.
	for start := 0; start < 3; start++ {
		part := probe[start : start+30]
		fragments = append(fragments,
			[]byte(base64.StdEncoding.EncodeToString(part)),
			[]byte(base64.URLEncoding.EncodeToString(part)))
	}
	for _, fragment := range fragments {
		if bytes.Contains(sealed, fragment) {
			return ErrProtectionReversible
		}
	}
	return nil
}

func base64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
