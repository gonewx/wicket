// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"errors"
	"reflect"
	"time"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/services"
	"github.com/lestrrat-go/jwx/v3/jwk"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
)

// SecurityToken is a token that has passed validation. It exposes the temporal
// bounds the handler reads when populating authentication properties after a
// successful sign-in.
type SecurityToken interface {
	// ValidTo reports the instant at which the token expires. Absent claims
	// yield the zero time. The bearer handler leaves the authentication
	// properties' Expires unset when ValidTo returns the zero time.
	ValidTo() time.Time
	// ValidFrom reports the instant from which the token is valid. Absent
	// claims yield the zero time.
	ValidFrom() time.Time
}

// IssuedAtProvider is an optional face a SecurityToken may implement to expose
// its issued-at (iat) instant. The handler populates the authentication
// properties' Issued value only when the validated token implements it and
// reports the claim as present.
type IssuedAtProvider interface {
	// IssuedAt reports the instant the token was issued and whether the iat
	// claim is present.
	IssuedAt() (time.Time, bool)
}

// SecurityTokenValidator reads and validates a bearer token. The handler holds
// an ordered list of validators and uses the first one that can read a given
// token.
type SecurityTokenValidator interface {
	// CanReadToken reports whether this validator recognizes the token's form.
	// It performs neither signature nor claim validation.
	CanReadToken(token string) bool

	// ValidateToken validates the token against the supplied parameters. On
	// success it returns the resulting principal and the validated token. A nil
	// principal signals that no subject could be established. A non-nil error
	// signals a validation failure; the handler moves on to the next validator
	// and, when no validator succeeds, reports the last such failure (raising
	// the AuthenticationFailed event) rather than a generic message.
	ValidateToken(token string, parameters *TokenValidationParameters) (*claims.ClaimsPrincipal, SecurityToken, error)
}

// TokenValidationParameters carries the standard inputs used when validating a
// bearer token. Zero-valued fields disable the corresponding check unless a
// default applies (see NewTokenValidationParameters).
type TokenValidationParameters struct {
	// ValidIssuer, when non-empty, requires the token issuer to match exactly.
	ValidIssuer string

	// ValidAudience, when non-empty, requires the token audience to contain the
	// value.
	ValidAudience string

	// Keys holds the verification key set. It is required when
	// RequireSignedTokens is true. It is read again for every token, so it may
	// be a set that refreshes itself, such as jwk.CachedSet.
	//
	// A key verifies the algorithms that fit its type and curve; one with an
	// alg verifies only that algorithm. A symmetric key is used only with an
	// alg of HS256, HS384 or HS512: whoever can read it can also issue tokens,
	// so it must never be published. A token with a kid is verified only with
	// keys of that kid. A token without one is tried with every key that fits,
	// and refused when more than 10 do.
	Keys jwk.Set

	// RequireSignedTokens toggles signature verification. While it is false
	// neither Keys nor ValidAlgorithms has an effect.
	RequireSignedTokens bool

	// ValidateLifetime toggles the exp/nbf/iat temporal checks.
	ValidateLifetime bool

	// Clock supplies the current time for the temporal checks. When nil the
	// underlying library falls back to the system clock. Injecting a clock keeps
	// validation deterministic under test.
	Clock services.SystemClock

	// ClockSkew is the tolerance applied to the exp/nbf/iat comparisons, absorbing
	// small clock differences between the token issuer and this validator. Zero
	// disables the tolerance (exact comparison).
	ClockSkew time.Duration

	// ValidateOptions are additional jwx validate options applied alongside the
	// temporal checks.
	ValidateOptions []jwxjwt.ValidateOption

	// RequireExpirationTime, when set, fails a token that carries no exp
	// claim with ErrTokenExpirationRequired. It applies whatever
	// ValidateLifetime says. The built-in SecurityTokenHandler checks it
	// itself; for a token produced by a custom SecurityTokenValidator the
	// bearer handler fails a token whose expiry is absent (ValidTo returning
	// the zero time). The default is false, under which a token without exp
	// never expires; resource servers are advised to set it.
	RequireExpirationTime bool

	// ValidTypes lists the typ headers a token may carry; every other token
	// fails with ErrTokenTypeNotAccepted. Types are compared without regard to
	// case and to one leading "application/". An empty string stands for a
	// token without a typ header. The list replaces the default, so an issuer
	// that uses both types needs []string{"at+jwt", "JWT"}.
	//
	// When it is empty, "at+jwt" is accepted, and "JWT" or no typ header only
	// while an audience is configured in ValidAudience or Options.Audience. An
	// audience checked with ValidateOptions does not count. A custom
	// SecurityTokenValidator has to check the type itself.
	ValidTypes []string

	// ValidAlgorithms narrows the signing algorithms a token may use, such as
	// []string{"RS256"}. When it is empty, every supported algorithm is
	// accepted: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512,
	// EdDSA, Ed25519, HS256, HS384 and HS512. It never adds one: while it holds
	// any other name every signed token fails with ErrInvalidValidAlgorithms.
	// List the asymmetric algorithms of the issuer when the keys come from a
	// remote key set.
	ValidAlgorithms []string

	// loaded is the Options the parameters were copied for, nil when they are
	// not a copy.
	loaded *Options
}

// ErrTokenExpirationRequired reports a token without an exp claim refused
// because TokenValidationParameters.RequireExpirationTime is set.
var ErrTokenExpirationRequired = errors.New("jwt: the token has no expiration time")

// ErrMissingSecurityToken reports a SecurityTokenValidator that returned a
// principal without a SecurityToken and without an error. The bearer handler
// counts it as a failure of that validator and moves on to the next one.
var ErrMissingSecurityToken = errors.New("jwt: the validator returned no security token")

// isNilSecurityToken reports whether token is nil, including a typed nil
// held in the interface (a nil pointer, map, slice, func or channel).
func isNilSecurityToken(token SecurityToken) bool {
	if token == nil {
		return true
	}
	v := reflect.ValueOf(token)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// DefaultClockSkew is the temporal tolerance applied when none is configured,
// matching the long-standing default of the reference implementation.
const DefaultClockSkew = 5 * time.Minute

// NewTokenValidationParameters returns parameters with safe defaults: signed
// tokens are required, the token lifetime is validated, and a small clock skew
// tolerance is applied.
func NewTokenValidationParameters() *TokenValidationParameters {
	return &TokenValidationParameters{
		RequireSignedTokens: true,
		ValidateLifetime:    true,
		ClockSkew:           DefaultClockSkew,
	}
}
