// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/internal/joseheader"
)

// ErrTokenTypeNotAccepted reports a token whose typ header is not accepted,
// see TokenValidationParameters.ValidTypes. The text of the error the handler
// reports names the type, the reason and what to change.
var ErrTokenTypeNotAccepted = errors.New("jwt: the token type is not accepted")

var (
	// ErrTokenCriticalHeader reports a token with a crit header. It names
	// extensions that must be understood to use the token (RFC 7515 section
	// 4.1.11), and none is supported.
	ErrTokenCriticalHeader = errors.New("jwt: the token has a crit header")
	// ErrTokenAlgorithmNotAccepted reports a token whose alg header is missing,
	// not supported or not listed in TokenValidationParameters.ValidAlgorithms.
	ErrTokenAlgorithmNotAccepted = errors.New("jwt: the signing algorithm of the token is not accepted")
	// ErrNoVerificationKey reports a token no key of
	// TokenValidationParameters.Keys can verify, because none has its kid or
	// fits its algorithm.
	ErrNoVerificationKey = errors.New("jwt: no key fits the token")
	// ErrTooManyVerificationKeys reports a token that more than 10 keys fit.
	// None of them is tried. An issuer avoids this by writing the kid.
	ErrTooManyVerificationKeys = errors.New("jwt: too many keys fit the token")
	// ErrInvalidValidAlgorithms reports a name in
	// TokenValidationParameters.ValidAlgorithms that is not supported.
	ErrInvalidValidAlgorithms = errors.New("jwt: ValidAlgorithms holds an unsupported algorithm")
)

// errTokenContent reports a token that does not hold a JSON object. This
// includes a token inside a token.
var errTokenContent = errors.New("jwt: the content of the token is not a JSON object; a token inside a token is not supported")

// readToken returns the claims of a token in the compact serialization, after
// it has verified the signature unless RequireSignedTokens is off. It removes
// one signature only, so the header that is checked is always the one of the
// claims.
func readToken(token string, parameters *TokenValidationParameters) (jwxjwt.Token, error) {
	var payload []byte
	if parameters.RequireSignedTokens {
		if err := checkValidAlgorithms(parameters.ValidAlgorithms); err != nil {
			return nil, err
		}
		verified, err := jws.Verify([]byte(token), jws.WithCompact(), jws.WithKeyProvider(verificationKeys(parameters)))
		if err != nil {
			return nil, err
		}
		payload = verified
	} else {
		message, err := jws.Parse([]byte(token), jws.WithCompact())
		if err != nil {
			return nil, err
		}
		payload = message.Payload()
	}

	critical, err := joseheader.HasCrit(token)
	if err != nil {
		return nil, err
	}
	if critical {
		return nil, ErrTokenCriticalHeader
	}

	if !bytes.HasPrefix(bytes.TrimLeft(payload, " \t\r\n"), []byte("{")) {
		return nil, errTokenContent
	}
	claims := jwxjwt.New()
	if err := json.Unmarshal(payload, claims); err != nil {
		return nil, fmt.Errorf("jwt: read the claims of the token: %w", err)
	}
	return claims, nil
}

// plainTokenType is the typ of a JWT that does not say what it is for.
const plainTokenType = "JWT"

const missingAudienceMessage = "a JWT bearer token was refused because its typ is JWT or missing and no audience is configured: set Options.Audience or TokenValidationParameters.ValidAudience, an audience check in ValidateOptions does not count; if no audience can be set, list every type the issuer uses in TokenValidationParameters.ValidTypes"

// tokenTypeError is the ErrTokenTypeNotAccepted of one token.
type tokenTypeError struct {
	typ    string
	reason string
	// noAudience is set when the token would be accepted with an audience
	// configured.
	noAudience bool
	// reported is set once the scheme that refused the token has warned about
	// the missing audience, so that a scheme forwarding to it does not.
	reported atomic.Bool
}

func (e *tokenTypeError) Error() string {
	return ErrTokenTypeNotAccepted.Error() + ": " + e.reason
}

func (e *tokenTypeError) Unwrap() error { return ErrTokenTypeNotAccepted }

// checkTokenType refuses a token whose typ header is not accepted. It reads
// the header with the parser that verifies the signature, so both see the same
// type.
func checkTokenType(token string, parameters *TokenValidationParameters) error {
	message, err := jws.Parse([]byte(token), jws.WithCompact())
	if err != nil {
		return err
	}
	typ, present := message.Signatures()[0].ProtectedHeaders().Type()
	described := "typ is missing"
	if present {
		described = fmt.Sprintf("typ is %q", typ)
	}

	if len(parameters.ValidTypes) > 0 {
		if listsTokenType(parameters.ValidTypes, typ, present) {
			return nil
		}
		return &tokenTypeError{typ: typ, reason: described + " and TokenValidationParameters.ValidTypes does not list it"}
	}

	if present && sameTokenType(typ, string(wicket.JwtTypesAccessToken)) {
		return nil
	}
	if present && !sameTokenType(typ, plainTokenType) {
		return &tokenTypeError{typ: typ, reason: described + "; if the issuer gives its access tokens this type, list it in TokenValidationParameters.ValidTypes"}
	}
	if parameters.ValidAudience != "" {
		return nil
	}
	return &tokenTypeError{
		typ:        typ,
		reason:     described + " and no audience is configured; set Options.Audience or TokenValidationParameters.ValidAudience (an audience check in ValidateOptions does not count), or list the types of the issuer in TokenValidationParameters.ValidTypes",
		noAudience: true,
	}
}

// listsTokenType reports whether types holds typ. Only the empty string stands
// for a token without a type.
func listsTokenType(types []string, typ string, present bool) bool {
	if !present {
		return slices.Contains(types, "")
	}
	return slices.ContainsFunc(types, func(listed string) bool { return sameTokenType(listed, typ) })
}

// sameTokenType compares two types as media types: without regard to case and
// to one leading "application/" (RFC 7515 section 4.1.9). Nothing equals a
// type without a name.
func sameTokenType(a, b string) bool {
	a, b = mediaSubtype(a), mediaSubtype(b)
	return a != "" && strings.EqualFold(a, b)
}

func mediaSubtype(typ string) string {
	const prefix = "application/"
	if len(typ) >= len(prefix) && strings.EqualFold(typ[:len(prefix)], prefix) {
		return typ[len(prefix):]
	}
	return typ
}

// Authenticate authenticates the request. It logs a warning, once for the
// options, when a token is refused only because no audience is configured.
func (h *Handler) Authenticate() (*auth.Result, error) {
	// Read before the events run, which may replace the parameters.
	options := h.loadedOptions()
	result, err := h.Handler.Authenticate()
	if result != nil {
		var refused *tokenTypeError
		if errors.As(result.Failure, &refused) && refused.noAudience && refused.reported.CompareAndSwap(false, true) {
			h.warnOnceFor(options, missingAudienceMessage, slog.String("typ", refused.typ))
		}
	}
	return result, err
}

// loadedOptions returns the options loaded for the scheme, also when
// InitializeHandler replaced them by a copy for the request. It does so only
// for ValidateOptions. Without them the options are shared, and an event of
// another request may be replacing the parameters, so they are not read.
func (h *Handler) loadedOptions() *Options {
	if h.Options != nil && len(h.Options.ValidateOptions) > 0 && h.Options.TokenValidationParameters != nil && h.Options.TokenValidationParameters.loaded != nil {
		return h.Options.TokenValidationParameters.loaded
	}
	return h.Options
}

// maxVerificationKeys bounds how many signature checks one token can cause.
const maxVerificationKeys = 10

var (
	rsaAlgorithms     = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
	ed25519Algorithms = []string{"EdDSA", "Ed25519"}
	hmacAlgorithms    = []string{"HS256", "HS384", "HS512"}
	// curveAlgorithms is a table of its own because jws.AlgorithmsForKey
	// returns ES256, ES384 and ES512 for every EC key.
	curveAlgorithms = map[jwa.EllipticCurveAlgorithm][]string{
		jwa.P256():    {"ES256"},
		jwa.P384():    {"ES384"},
		jwa.P521():    {"ES512"},
		jwa.Ed25519(): ed25519Algorithms,
	}
	supportedAlgorithms = slices.Concat(rsaAlgorithms, []string{"ES256", "ES384", "ES512"}, ed25519Algorithms, hmacAlgorithms)
)

// checkValidAlgorithms refuses a list that names an unsupported algorithm.
func checkValidAlgorithms(algorithms []string) error {
	for _, algorithm := range algorithms {
		if !slices.Contains(supportedAlgorithms, algorithm) {
			return fmt.Errorf("%w: %q", ErrInvalidValidAlgorithms, algorithm)
		}
	}
	return nil
}

// verificationKeys provides the keys a signature is checked with. The header
// of the token only selects among what the keys and the host allow.
func verificationKeys(parameters *TokenValidationParameters) jws.KeyProvider {
	return jws.KeyProviderFunc(func(_ context.Context, sink jws.KeySink, signature *jws.Signature, _ *jws.Message) error {
		header := signature.ProtectedHeaders()
		algorithm, present := header.Algorithm()
		if !present {
			return fmt.Errorf("%w: alg is missing", ErrTokenAlgorithmNotAccepted)
		}
		name := algorithm.String()
		if !slices.Contains(supportedAlgorithms, name) ||
			len(parameters.ValidAlgorithms) > 0 && !slices.Contains(parameters.ValidAlgorithms, name) {
			return fmt.Errorf("%w: alg is %q", ErrTokenAlgorithmNotAccepted, name)
		}
		kid, hasKid := header.KeyID()
		keys, err := candidateKeys(parameters.Keys, name, kid, hasKid)
		if err != nil {
			return err
		}
		for _, key := range keys {
			sink.Key(algorithm, key)
		}
		return nil
	})
}

// candidateKeys returns the keys of set that fit a token of the algorithm,
// only those of its kid when it has one.
func candidateKeys(set jwk.Set, algorithm, kid string, hasKid bool) ([]jwk.Key, error) {
	var candidates []jwk.Key
	if set != nil {
		for i := range set.Len() {
			// A set that refreshes itself may have become shorter.
			key, ok := set.Key(i)
			if !ok {
				continue
			}
			if keyID, present := key.KeyID(); hasKid && (!present || keyID != kid) {
				continue
			}
			if !keyFits(key, algorithm) {
				continue
			}
			if len(candidates) == maxVerificationKeys {
				return nil, fmt.Errorf("%w: more than %d for alg %q", ErrTooManyVerificationKeys, maxVerificationKeys, algorithm)
			}
			candidates = append(candidates, key)
		}
	}
	if len(candidates) == 0 {
		if hasKid {
			return nil, fmt.Errorf("%w: alg is %q and kid is %q", ErrNoVerificationKey, algorithm, kid)
		}
		return nil, fmt.Errorf("%w: alg is %q and kid is missing", ErrNoVerificationKey, algorithm)
	}
	return candidates, nil
}

// keyFits reports whether key may verify signatures of the algorithm.
func keyFits(key jwk.Key, algorithm string) bool {
	if jwk.IsUnsupportedKey(key) {
		return false
	}
	// An empty use says nothing.
	if use, ok := key.KeyUsage(); ok && use != "" && use != jwk.ForSignature.String() {
		return false
	}
	if stated, ok := key.Algorithm(); ok {
		return stated.String() == algorithm && slices.Contains(keyAlgorithms(key), algorithm)
	}
	// Without an alg a symmetric key would also accept what was never meant
	// to be a secret, such as the text of a public key.
	if key.KeyType() == jwa.OctetSeq() {
		return false
	}
	if operations, ok := key.KeyOps(); ok && !slices.Contains(operations, jwk.KeyOpVerify) {
		return false
	}
	return slices.Contains(keyAlgorithms(key), algorithm)
}

// keyAlgorithms returns the algorithms the type and the curve of key allow. The
// key decides the family, so a public key is never used for an HMAC.
func keyAlgorithms(key jwk.Key) []string {
	switch key.KeyType() {
	case jwa.RSA():
		return rsaAlgorithms
	case jwa.EC(), jwa.OKP():
		if curved, ok := key.(interface {
			Crv() (jwa.EllipticCurveAlgorithm, bool)
		}); ok {
			curve, _ := curved.Crv()
			return curveAlgorithms[curve]
		}
	case jwa.OctetSeq():
		if symmetric, ok := key.(jwk.SymmetricKey); ok {
			if octets, _ := symmetric.Octets(); len(octets) > 0 {
				return hmacAlgorithms
			}
		}
	}
	return nil
}
