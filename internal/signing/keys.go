// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signing

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"reflect"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket/internal/publickey"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

// The types of key the checks tell apart, as the reasons name them.
const (
	kindRSA       = "RSA"
	kindEC        = "EC"
	kindEd25519   = "Ed25519"
	kindECDH      = "ECDH"
	kindSymmetric = "oct"
)

// requirement is the key an algorithm needs. curve and bits apply when set.
type requirement struct {
	kind  string
	curve string
	bits  int
}

// requirements holds RFC 7518 sections 3.2 to 3.5 and RFC 8037 section 3.1.
var requirements = map[string]requirement{
	"RS256":   {kind: kindRSA, bits: 2048},
	"RS384":   {kind: kindRSA, bits: 2048},
	"RS512":   {kind: kindRSA, bits: 2048},
	"PS256":   {kind: kindRSA, bits: 2048},
	"PS384":   {kind: kindRSA, bits: 2048},
	"PS512":   {kind: kindRSA, bits: 2048},
	"ES256":   {kind: kindEC, curve: "P-256"},
	"ES384":   {kind: kindEC, curve: "P-384"},
	"ES512":   {kind: kindEC, curve: "P-521"},
	"EdDSA":   {kind: kindEd25519, bits: 256},
	"Ed25519": {kind: kindEd25519, bits: 256},
	"HS256":   {kind: kindSymmetric, bits: 256},
	"HS384":   {kind: kindSymmetric, bits: 384},
	"HS512":   {kind: kindSymmetric, bits: 512},
}

// keyForm is what the checks need to know of a key.
type keyForm struct {
	kind   string
	curve  string
	bits   int
	public bool
}

// errNoAlgorithm is the reason for a key without an algorithm.
var errNoAlgorithm = errors.New("it has no algorithm")

// CheckCredential returns why credential cannot sign with its algorithm, or
// nil. A type of key and an algorithm it does not know pass: a host may have
// registered a signer of its own for them. The reason never holds key
// material. credential must not be nil.
//
// A crypto.Signer other than those of the standard library is judged by its
// Public method, which is called every time.
func CheckCredential(credential *tokens.SigningCredentials) error {
	algorithm := credential.Algorithm
	switch {
	case algorithm == "":
		return errNoAlgorithm
	case algorithm == jwa.NoSignature().String():
		return errors.New("the algorithm none does not sign")
	case isNil(credential.Key):
		return fmt.Errorf("%s has no key", algorithm)
	}
	needed, ok := requirements[algorithm]
	if !ok {
		return nil
	}
	key := credential.Key
	if exported, ok := export(key); ok {
		key = exported
	}
	form, known := formOf(key)
	if !known {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil
		}
		if form, ok = formOfSigner(signer); !ok {
			return fmt.Errorf("%s: the signer has no usable public key: Public has to return *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey", algorithm)
		}
	}
	if form.public {
		return fmt.Errorf("%s has only a public key, which cannot sign", algorithm)
	}
	return needed.check(algorithm, form)
}

// CheckValidationKey returns why info can neither be published nor verify a
// token, or nil. Unlike CheckCredential it refuses what it does not know: one
// key that cannot be published fails the whole key set document. The reason
// never holds key material. info must not be nil.
func CheckValidationKey(info *models.SecurityKeyInfo) (reason error) {
	// A half-built key of the host must not fail the requests of others.
	defer func() {
		if recover() != nil {
			reason = fmt.Errorf("%T is not a complete public key", info.Key)
		}
	}()
	algorithm := info.SigningAlgorithm
	if algorithm == "" {
		return errNoAlgorithm
	}
	if known, ok := jwa.LookupSignatureAlgorithm(algorithm); !ok || known == jwa.NoSignature() {
		return fmt.Errorf("%q is not a signature algorithm", algorithm)
	}
	if isNil(info.Key) {
		return fmt.Errorf("%s has no key", algorithm)
	}
	key := info.Key
	if exported, ok := export(key); ok {
		key = exported
	}
	form, known := formOf(key)
	if form.kind == kindSymmetric {
		return publickey.ErrSymmetric
	}
	needed, required := requirements[algorithm]
	if known && required {
		if err := needed.check(algorithm, form); err != nil {
			return err
		}
	}
	// The error of the library is left out, it may repeat the key.
	if _, err := publickey.JWK(info); err != nil {
		return fmt.Errorf("%T is not a public key", info.Key)
	}
	if !known && required {
		return fmt.Errorf("%s needs a key of type %s, not %T", algorithm, needed.kind, key)
	}
	return nil
}

func (r requirement) check(algorithm string, form keyForm) error {
	switch {
	case form.kind != r.kind:
		return fmt.Errorf("%s needs a key of type %s, not %s", algorithm, r.kind, form.kind)
	case form.curve != r.curve:
		return fmt.Errorf("%s needs a key on curve %s, not %s", algorithm, r.curve, form.curve)
	case form.bits < r.bits:
		return fmt.Errorf("%s needs a key of at least %d bits, not %d", algorithm, r.bits, form.bits)
	}
	return nil
}

func isNil(key any) bool {
	if key == nil {
		return true
	}
	v := reflect.ValueOf(key)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// export returns the key a jwk.Key holds.
func export(key any) (any, bool) {
	wrapped, ok := key.(jwk.Key)
	if !ok {
		return nil, false
	}
	var raw any
	if err := jwk.Export(wrapped, &raw); err != nil {
		return nil, false
	}
	return raw, true
}

// formOf describes the keys of the standard library. known is false for any
// other key. No pointer it is given is nil.
func formOf(key any) (form keyForm, known bool) {
	switch key := key.(type) {
	case *rsa.PrivateKey:
		return rsaForm(&key.PublicKey, false), true
	case rsa.PrivateKey:
		return rsaForm(&key.PublicKey, false), true
	case *rsa.PublicKey:
		return rsaForm(key, true), true
	case rsa.PublicKey:
		return rsaForm(&key, true), true
	case *ecdsa.PrivateKey:
		return ecForm(&key.PublicKey, false), true
	case ecdsa.PrivateKey:
		return ecForm(&key.PublicKey, false), true
	case *ecdsa.PublicKey:
		return ecForm(key, true), true
	case ecdsa.PublicKey:
		return ecForm(&key, true), true
	case ed25519.PrivateKey:
		return edForm(len(key) == ed25519.PrivateKeySize, false), true
	case *ed25519.PrivateKey:
		return edForm(len(*key) == ed25519.PrivateKeySize, false), true
	case ed25519.PublicKey:
		return edForm(len(key) == ed25519.PublicKeySize, true), true
	case *ed25519.PublicKey:
		return edForm(len(*key) == ed25519.PublicKeySize, true), true
	case *ecdh.PrivateKey:
		return keyForm{kind: kindECDH}, true
	case *ecdh.PublicKey:
		return keyForm{kind: kindECDH, public: true}, true
	case []byte:
		return keyForm{kind: kindSymmetric, bits: 8 * len(key)}, true
	}
	return keyForm{}, false
}

// formOfSigner describes a signer of the host by its public key. ok is false
// when it names none the signing library accepts from a signer.
func formOfSigner(signer crypto.Signer) (form keyForm, ok bool) {
	// The signer may embed a nil one.
	defer func() {
		if recover() != nil {
			form, ok = keyForm{}, false
		}
	}()
	switch public := signer.Public().(type) {
	case *rsa.PublicKey:
		return rsaForm(public, false), public != nil
	case *ecdsa.PublicKey:
		return ecForm(public, false), public != nil
	case ed25519.PublicKey:
		return edForm(len(public) == ed25519.PublicKeySize, false), true
	}
	return keyForm{}, false
}

func rsaForm(key *rsa.PublicKey, public bool) keyForm {
	form := keyForm{kind: kindRSA, public: public}
	if key.N != nil {
		form.bits = key.N.BitLen()
	}
	return form
}

func ecForm(key *ecdsa.PublicKey, public bool) keyForm {
	form := keyForm{kind: kindEC, curve: "an unknown one", public: public}
	if key.Curve != nil {
		form.curve = key.Curve.Params().Name
	}
	return form
}

// edForm has no bits when the key does not have its full length.
func edForm(complete, public bool) keyForm {
	form := keyForm{kind: kindEd25519, public: public}
	if complete {
		form.bits = 256
	}
	return form
}
