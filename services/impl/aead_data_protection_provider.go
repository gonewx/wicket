// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/gonewx/wicket/dp"
)

// DataProtectionKeyMinLength is the minimum length in bytes of the key of an
// AEADDataProtectionProvider.
const DataProtectionKeyMinLength = 32

const (
	// aeadDataProtectionInfo opens the HKDF info and the AEAD additional data
	// of every protector; the purpose chain follows it.
	aeadDataProtectionInfo = "wicket.dataprotection.v1"
	// aeadDataProtectionVersion is the first byte of every protected payload.
	aeadDataProtectionVersion byte = 0x01
	// aeadDataProtectionKeyLength is the length of a derived AES-256 key.
	aeadDataProtectionKeyLength = 32
	aeadDataProtectionNonceSize = 12
)

// errAEADDataProtectionInvalid is returned for every payload Unprotect cannot
// open; the cause is not disclosed.
var errAEADDataProtectionInvalid = errors.New("data protection: invalid protected payload")

// AEADDataProtectionProvider protects payloads with AES-256-GCM under a key
// derived with HKDF-SHA256 from the provider key and the purpose chain of the
// protector, so protectors of different purpose chains cannot open each
// other's payloads. The protected form is
// base64url(0x01 || nonce(12) || ciphertext||tag) without padding. Unprotect
// rejects every payload it did not seal itself; it never falls back to a
// plain decoding.
type AEADDataProtectionProvider struct {
	key []byte
}

// NewAEADDataProtectionProvider returns a provider keyed with a copy of key.
// It fails for a key shorter than DataProtectionKeyMinLength.
func NewAEADDataProtectionProvider(key []byte) (*AEADDataProtectionProvider, error) {
	if len(key) < DataProtectionKeyMinLength {
		return nil, fmt.Errorf("data protection key must be at least %d bytes, got %d", DataProtectionKeyMinLength, len(key))
	}
	return &AEADDataProtectionProvider{key: append([]byte(nil), key...)}, nil
}

// Create returns the protector of the purpose chain made of purpose alone.
func (p *AEADDataProtectionProvider) Create(purpose string) dp.DataProtector {
	return newAEADDataProtector(p.key, []string{purpose})
}

type aeadDataProtector struct {
	key      []byte
	purposes []string
	info     []byte
	aead     cipher.AEAD
}

// aeadDataProtectionInfoFor encodes the purpose chain without ambiguity: every
// segment is preceded by its length as a 4 byte big-endian integer.
func aeadDataProtectionInfoFor(purposes []string) []byte {
	info := []byte(aeadDataProtectionInfo)
	for _, purpose := range purposes {
		info = binary.BigEndian.AppendUint32(info, uint32(len(purpose)))
		info = append(info, purpose...)
	}
	return info
}

func newAEADDataProtector(key []byte, purposes []string) *aeadDataProtector {
	info := aeadDataProtectionInfoFor(purposes)
	derived, err := hkdf.Key(sha256.New, key, nil, string(info), aeadDataProtectionKeyLength)
	if err != nil {
		panic(fmt.Sprintf("data protection: derive key: %v", err))
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		panic(fmt.Sprintf("data protection: create cipher: %v", err))
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(fmt.Sprintf("data protection: create GCM: %v", err))
	}
	return &aeadDataProtector{key: key, purposes: purposes, info: info, aead: aead}
}

// Create returns the protector of this protector's purpose chain extended by
// purpose.
func (p *aeadDataProtector) Create(purpose string) dp.DataProtector {
	purposes := make([]string, 0, len(p.purposes)+1)
	purposes = append(purposes, p.purposes...)
	purposes = append(purposes, purpose)
	return newAEADDataProtector(p.key, purposes)
}

// Protect seals data under a fresh random nonce. It panics when the system
// random source fails.
func (p *aeadDataProtector) Protect(data []byte) []byte {
	payload := make([]byte, 1+aeadDataProtectionNonceSize, 1+aeadDataProtectionNonceSize+len(data)+p.aead.Overhead())
	payload[0] = aeadDataProtectionVersion
	if _, err := rand.Read(payload[1:]); err != nil {
		panic(fmt.Sprintf("data protection: read nonce: %v", err))
	}
	payload = p.aead.Seal(payload, payload[1:], data, p.info)
	out := make([]byte, base64.RawURLEncoding.EncodedLen(len(payload)))
	base64.RawURLEncoding.Encode(out, payload)
	return out
}

// Unprotect opens a payload sealed by Protect of a protector with the same key
// and purpose chain. Any other input is an error.
func (p *aeadDataProtector) Unprotect(data []byte) ([]byte, error) {
	// The decoder skips CR and LF even in strict mode; the protected form
	// never contains them.
	if bytes.ContainsAny(data, "\r\n") {
		return nil, errAEADDataProtectionInvalid
	}
	encoding := base64.RawURLEncoding.Strict()
	payload := make([]byte, encoding.DecodedLen(len(data)))
	n, err := encoding.Decode(payload, data)
	if err != nil {
		return nil, errAEADDataProtectionInvalid
	}
	payload = payload[:n]
	if len(payload) < 1+aeadDataProtectionNonceSize+p.aead.Overhead() || payload[0] != aeadDataProtectionVersion {
		return nil, errAEADDataProtectionInvalid
	}
	nonce := payload[1 : 1+aeadDataProtectionNonceSize]
	plain, err := p.aead.Open(nil, nonce, payload[1+aeadDataProtectionNonceSize:], p.info)
	if err != nil {
		return nil, errAEADDataProtectionInvalid
	}
	if plain == nil {
		plain = []byte{}
	}
	return plain, nil
}
