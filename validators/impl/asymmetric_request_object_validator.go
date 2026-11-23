// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"

	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// asymmetricRequestObjectSigningAlgorithms are the JWS algorithms a request
// object may be signed with while only asymmetric signatures are accepted.
var asymmetricRequestObjectSigningAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
}

// AsymmetricRequestObjectSigningAlgorithms returns a copy of the algorithms
// the asymmetric request object validator accepts.
func AsymmetricRequestObjectSigningAlgorithms() []string {
	return slices.Clone(asymmetricRequestObjectSigningAlgorithms)
}

// highSecurityProfileSigningAlgorithms are the JWS algorithms the high
// security profile accepts for every JWT it verifies or issues: client
// assertions, DPoP proofs, request objects and the server's own signing
// credentials.
var highSecurityProfileSigningAlgorithms = []string{"PS256", "ES256"}

// HighSecurityProfileSigningAlgorithms returns a copy of the algorithms the
// high security profile accepts: PS256 and ES256.
func HighSecurityProfileSigningAlgorithms() []string {
	return slices.Clone(highSecurityProfileSigningAlgorithms)
}

// errSymmetricRequestObject is returned for every request object the
// decorator refuses. Its text never carries the request object.
var errSymmetricRequestObject = errors.New("request object is not signed with an accepted asymmetric algorithm")

// AsymmetricRequestObjectValidator decorates a request object validator so
// that only request objects signed with an asymmetric algorithm are
// accepted. The header algorithm is checked before anything else, and the
// wrapped validator only ever sees the client's non-symmetric keys: a key
// that names its own algorithm is used with that algorithm whatever the
// header says, so the header check alone could be bypassed. A validator
// built with NewHighSecurityProfileRequestObjectValidator accepts only the
// algorithms of the high security profile and also withholds every key that
// names an algorithm outside them.
type AsymmetricRequestObjectValidator struct {
	inner      validators.JwtRequestValidator
	algorithms []string
	// narrowed withholds keys naming an algorithm outside algorithms.
	narrowed bool
}

var _ validators.JwtRequestValidator = (*AsymmetricRequestObjectValidator)(nil)

// NewAsymmetricRequestObjectValidator wraps inner.
func NewAsymmetricRequestObjectValidator(inner validators.JwtRequestValidator) *AsymmetricRequestObjectValidator {
	return &AsymmetricRequestObjectValidator{inner: inner, algorithms: asymmetricRequestObjectSigningAlgorithms}
}

// NewHighSecurityProfileRequestObjectValidator wraps inner so that only
// request objects signed with PS256 or ES256 are accepted. Besides the
// symmetric keys, the wrapped validator never sees a key that names its own
// algorithm outside that set: such a key would be used with its own
// algorithm whatever the header says.
func NewHighSecurityProfileRequestObjectValidator(inner validators.JwtRequestValidator) *AsymmetricRequestObjectValidator {
	return &AsymmetricRequestObjectValidator{inner: inner, algorithms: highSecurityProfileSigningAlgorithms, narrowed: true}
}

// Algorithms returns a copy of the header algorithms the validator accepts.
func (v *AsymmetricRequestObjectValidator) Algorithms() []string {
	return slices.Clone(v.algorithms)
}

// Inner returns the wrapped validator.
func (v *AsymmetricRequestObjectValidator) Inner() validators.JwtRequestValidator {
	return v.inner
}

// Validate refuses a request object that is not a compact serialization
// with an accepted asymmetric header algorithm, and otherwise hands a copy
// of the context, whose client carries no symmetric key, to the wrapped
// validator. A refusal is always (nil, error).
func (v *AsymmetricRequestObjectValidator) Validate(ctx *validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	if ctx == nil || ctx.Client == nil {
		return nil, errSymmetricRequestObject
	}
	if !acceptedHeaderAlgorithm(ctx.JwtTokenString, v.algorithms) {
		return nil, errSymmetricRequestObject
	}

	client := *ctx.Client
	client.ClientSecrets = withoutSymmetricKeys(ctx.Client.ClientSecrets)
	if v.narrowed {
		client.ClientSecrets = withoutForeignAlgorithmKeys(client.ClientSecrets, v.algorithms)
	}
	stripped := *ctx
	stripped.Client = &client
	return v.inner.Validate(&stripped)
}

// acceptedHeaderAlgorithm reports whether token is a JWS compact
// serialization whose protected header names one of accepted.
func acceptedHeaderAlgorithm(token string, accepted []string) bool {
	segments := strings.Split(token, ".")
	if len(segments) != 3 || segments[0] == "" {
		return false
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return false
	}
	algorithm, ok := exactAlgorithmMember(rawHeader)
	return ok && slices.Contains(accepted, algorithm)
}

// exactAlgorithmMember walks the top-level members of a JSON object header
// and returns the string value of the member named exactly "alg". It fails
// when that member is missing, appears more than once, is not a string, or
// when any other member name equals "alg" without regard to case.
func exactAlgorithmMember(rawHeader []byte) (string, bool) {
	decoder := json.NewDecoder(bytes.NewReader(rawHeader))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", false
	}
	algorithm, found := "", false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return "", false
		}
		name, ok := token.(string)
		if !ok {
			return "", false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", false
		}
		if !strings.EqualFold(name, "alg") {
			continue
		}
		if name != "alg" || found {
			return "", false
		}
		if err := json.Unmarshal(value, &algorithm); err != nil {
			return "", false
		}
		found = true
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return "", false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", false
	}
	return algorithm, found
}

// withoutSymmetricKeys returns a new slice holding every secret that does
// not yield a symmetric (oct) key. Each secret is judged by the same key
// parsing the client applies, one secret at a time.
func withoutSymmetricKeys(secrets []*storage_models.Secret) []*storage_models.Secret {
	kept := make([]*storage_models.Secret, 0, len(secrets))
	for _, secret := range secrets {
		if secret == nil {
			continue
		}
		if yieldsSymmetricKey(secret) {
			continue
		}
		kept = append(kept, secret)
	}
	return kept
}

func yieldsSymmetricKey(secret *storage_models.Secret) bool {
	keys := (&storage_models.Client{ClientSecrets: []*storage_models.Secret{secret}}).GetKeys()
	for i := 0; i < keys.Len(); i++ {
		key, ok := keys.Key(i)
		if ok && key.KeyType() == jwa.OctetSeq() {
			return true
		}
	}
	return false
}

// withoutForeignAlgorithmKeys returns a new slice holding every secret none
// of whose keys names an algorithm outside accepted. A key without an alg
// member is kept: it is only used with the header algorithm, which was
// already checked. Each secret is judged by the same key parsing the client
// applies, one secret at a time.
func withoutForeignAlgorithmKeys(secrets []*storage_models.Secret, accepted []string) []*storage_models.Secret {
	kept := make([]*storage_models.Secret, 0, len(secrets))
	for _, secret := range secrets {
		if secret == nil || yieldsForeignAlgorithmKey(secret, accepted) {
			continue
		}
		kept = append(kept, secret)
	}
	return kept
}

func yieldsForeignAlgorithmKey(secret *storage_models.Secret, accepted []string) bool {
	keys := (&storage_models.Client{ClientSecrets: []*storage_models.Secret{secret}}).GetKeys()
	for i := 0; i < keys.Len(); i++ {
		key, ok := keys.Key(i)
		if !ok {
			continue
		}
		if algorithm, named := key.Algorithm(); named && !slices.Contains(accepted, algorithm.String()) {
			return true
		}
	}
	return false
}
