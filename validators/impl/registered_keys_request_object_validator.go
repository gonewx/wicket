// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/internal/joseheader"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var _ validators.JwtRequestValidator = (*RegisteredKeysRequestObjectValidator)(nil)

// maxRequestObjectVerifications bounds the keys tried for one request object,
// whose sender need not be authenticated.
const maxRequestObjectVerifications = 10

var errUnverifiedRequestObject = errors.New("no registered key of the client verifies the request object")

// RegisteredKeysRequestObjectValidator finds the registered key of the client
// that verifies a request object and has the wrapped validator check the
// object with that key alone. It tries, in this order, and goes on only while
// no key verified the object:
//
//  1. the ClientSecrets with the key id of the object; all of them when the
//     object names none
//  2. Jwks
//  3. the ClientSecrets without a key id, such as certificates
//  4. JwksUri, while it may be fetched
//
// Neither Jwks nor JwksUri is used by a client that registers both (RFC 7591
// section 2). Expired secrets are left out.
//
// Once a key verified the object, the verdict of the wrapped validator is
// final: an object that expired or is meant for someone else causes no
// further attempt and no fetch.
type RegisteredKeysRequestObjectValidator struct {
	inner     validators.JwtRequestValidator
	keys      *clientassertion.KeySource
	clock     services.SystemClock
	fetchJwks bool
}

// NewRegisteredKeysRequestObjectValidator returns a validator that hands inner
// a copy of the context whose client holds the verifying key only. fetchJwks
// allows it to fetch the JwksUri of a client.
func NewRegisteredKeysRequestObjectValidator(
	inner validators.JwtRequestValidator,
	keys *clientassertion.KeySource,
	clock services.SystemClock,
	fetchJwks bool,
) *RegisteredKeysRequestObjectValidator {
	return &RegisteredKeysRequestObjectValidator{inner: inner, keys: keys, clock: clock, fetchJwks: fetchJwks}
}

// Inner returns the wrapped validator.
func (v *RegisteredKeysRequestObjectValidator) Inner() validators.JwtRequestValidator { return v.inner }

// Validate refuses a request object with a crit header, one whose content is
// not exactly one JSON object, and one no registered key verifies. The errors
// of this type never quote the request object.
func (v *RegisteredKeysRequestObjectValidator) Validate(ctx *validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	if ctx == nil || ctx.Client == nil || strings.TrimSpace(ctx.JwtTokenString) == "" {
		return v.inner.Validate(ctx)
	}
	object, ok := readRequestObject(ctx.JwtTokenString)
	if !ok {
		return nil, errUnverifiedRequestObject
	}
	if err := joseheader.CheckForm(ctx.JwtTokenString); err != nil {
		return nil, err
	}
	key := v.verifyingKey(object, ctx.Client)
	if key == nil {
		return nil, errUnverifiedRequestObject
	}
	secret, err := object.secretOf(key)
	if err != nil {
		return nil, errUnverifiedRequestObject
	}
	client := *ctx.Client
	client.ClientSecrets = []*storage_models.Secret{secret}
	narrowed := *ctx
	narrowed.Client = &client
	return v.inner.Validate(&narrowed)
}

func (v *RegisteredKeysRequestObjectValidator) verifyingKey(object *parsedRequestObject, client *storage_models.Client) jwk.Key {
	registered := v.unexpiredKeys(client.ClientSecrets)
	first, last := registered, []jwk.Key(nil)
	if object.keyId != "" {
		first = slices.DeleteFunc(slices.Clone(registered), func(key jwk.Key) bool { return keyIdOf(key) != object.keyId })
		last = slices.DeleteFunc(slices.Clone(registered), func(key jwk.Key) bool { return keyIdOf(key) != "" })
	}
	if key := object.verifiedBy(first); key != nil {
		return key
	}
	if client.Jwks != "" && client.JwksUri == "" {
		if key := object.verifiedBy(v.jwksKeys(object, clientassertion.Principal{ID: client.ClientId, Jwks: client.Jwks})); key != nil {
			return key
		}
	}
	if key := object.verifiedBy(last); key != nil {
		return key
	}
	if v.fetchJwks && client.JwksUri != "" && client.Jwks == "" && object.attempts > 0 {
		return object.verifiedBy(v.jwksKeys(object, clientassertion.Principal{ID: client.ClientId, JwksUri: client.JwksUri}))
	}
	return nil
}

// jwksKeys returns the keys of a JWK Set that fit the object, by the rules for
// client assertions. A set that cannot be read or fetched has none.
//
// The validation context carries no context of the request, so a request whose
// sender is gone still waits for a fetch, up to JwksFetchTimeout.
func (v *RegisteredKeysRequestObjectValidator) jwksKeys(object *parsedRequestObject, principal clientassertion.Principal) []jwk.Key {
	found, err := v.keys.VerificationKeys(context.Background(), principal, object.algorithm.String(), object.keyId)
	if err != nil {
		return nil
	}
	keys := make([]jwk.Key, 0, len(found))
	for _, public := range found {
		if key, err := jwk.Import(public); err == nil {
			keys = append(keys, key)
		}
	}
	return keys
}

// unexpiredKeys returns the keys the secrets hold. A record that cannot be
// read, or a member of a JWK Set that cannot, holds none.
func (v *RegisteredKeysRequestObjectValidator) unexpiredKeys(secrets []*storage_models.Secret) []jwk.Key {
	now := v.clock.Now()
	var keys []jwk.Key
	for _, secret := range secrets {
		if secret == nil || (!secret.Expiration.IsZero() && !now.Before(secret.Expiration)) {
			continue
		}
		switch secret.Type {
		case wicket.SecretTypesJsonWebKey:
			keys = append(keys, parseJsonWebKeys([]byte(secret.Value))...)
		case wicket.SecretTypesX509CertificateBase64:
			keys = append(keys, parseCertificateKey(secret.Value)...)
		}
	}
	return keys
}

// parseJsonWebKeys reads a JWK or a JWK Set.
func parseJsonWebKeys(document []byte) []jwk.Key {
	members := []json.RawMessage{document}
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &set); err == nil && set.Keys != nil {
		members = *set.Keys
	}
	keys := make([]jwk.Key, 0, len(members))
	for _, member := range members {
		if key, err := jwk.ParseKey(member); err == nil {
			keys = append(keys, key)
		}
	}
	return keys
}

// parseCertificateKey reads the public key of a base64 encoded certificate.
// Client.GetKeys expects a base64 encoded JWK under this secret type, which
// therefore works as well.
func parseCertificateKey(value string) []jwk.Key {
	document, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil
	}
	certificate, err := x509.ParseCertificate(document)
	if err != nil {
		return parseJsonWebKeys(document)
	}
	key, err := jwk.Import(certificate.PublicKey)
	if err != nil {
		return nil
	}
	return []jwk.Key{key}
}

func keyIdOf(key jwk.Key) string {
	id, _ := key.KeyID()
	return id
}

// parsedRequestObject is a request object whose signature is to be verified.
type parsedRequestObject struct {
	raw       []byte
	algorithm jwa.SignatureAlgorithm
	keyId     string
	// attempts is the number of keys that may still be tried.
	attempts int
}

// readRequestObject reads the header of a JWS compact serialization. It fails
// when alg is missing, repeated, written in another case or unknown.
func readRequestObject(token string) (*parsedRequestObject, bool) {
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return nil, false
	}
	header, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return nil, false
	}
	name, ok := exactAlgorithmMember(header)
	if !ok {
		return nil, false
	}
	algorithm, ok := jwa.LookupSignatureAlgorithm(name)
	if !ok {
		return nil, false
	}
	message, err := jws.Parse([]byte(token), jws.WithCompact())
	if err != nil || len(message.Signatures()) != 1 {
		return nil, false
	}
	keyId, _ := message.Signatures()[0].ProtectedHeaders().KeyID()
	return &parsedRequestObject{raw: []byte(token), algorithm: algorithm, keyId: keyId, attempts: maxRequestObjectVerifications}, true
}

// verifiedBy returns the first of keys that verifies the object. Only keys
// that fit its algorithm count as attempts.
func (o *parsedRequestObject) verifiedBy(keys []jwk.Key) jwk.Key {
	for _, key := range keys {
		if !o.fits(key) {
			continue
		}
		if o.attempts == 0 {
			return nil
		}
		o.attempts--
		public, err := key.PublicKey()
		if err != nil {
			continue
		}
		if _, err := jws.Verify(o.raw, jws.WithKey(o.algorithm, public)); err == nil {
			return public
		}
	}
	return nil
}

// fits reports whether the type, the curve, alg and use of key allow it to
// verify the object (RFC 8725 section 3.1).
func (o *parsedRequestObject) fits(key jwk.Key) bool {
	if use, named := key.KeyUsage(); named && use != "" && use != "sig" {
		return false
	}
	if algorithm, named := key.Algorithm(); named && algorithm.String() != "" && algorithm.String() != o.algorithm.String() {
		return false
	}
	algorithms, err := jws.AlgorithmsForKey(key)
	return err == nil && slices.Contains(algorithms, o.algorithm)
}

// secretOf returns key as the one secret of the client handed to the wrapped
// validator. That validator verifies the signature again: it looks the key up
// by the key id of the object, which a key registered without one takes over.
func (o *parsedRequestObject) secretOf(key jwk.Key) (*storage_models.Secret, error) {
	if err := key.Set(jwk.AlgorithmKey, o.algorithm); err != nil {
		return nil, err
	}
	if o.keyId != "" {
		if err := key.Set(jwk.KeyIDKey, o.keyId); err != nil {
			return nil, err
		}
	}
	value, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesJsonWebKey
	secret.Value = string(value)
	return secret, nil
}
