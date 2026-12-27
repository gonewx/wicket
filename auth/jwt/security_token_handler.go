// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"time"

	"github.com/gonewx/wicket/claims"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
)

// SecurityTokenHandler is the default SecurityTokenValidator. It delegates all
// cryptography and standard-claim validation to jwx/v3 and holds no signing key
// material of its own.
type SecurityTokenHandler struct{}

// NewSecurityTokenHandler returns the default jwx-backed validator.
func NewSecurityTokenHandler() *SecurityTokenHandler {
	return &SecurityTokenHandler{}
}

var _ SecurityTokenValidator = (*SecurityTokenHandler)(nil)

// CanReadToken reports whether the value has the compact JWS shape: three
// base64url segments separated by dots, where the header and payload segments
// are non-empty and the signature segment may be empty. It is a lightweight
// string scan that decodes nothing and performs neither signature nor claim
// validation; ValidateToken does the full parse.
func (h *SecurityTokenHandler) CanReadToken(token string) bool {
	dots := 0
	segmentLen := 0
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c == '.':
			if segmentLen == 0 { // header or payload segment is empty
				return false
			}
			dots++
			if dots > 2 {
				return false
			}
			segmentLen = 0
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			segmentLen++
		default:
			return false
		}
	}
	return dots == 2
}

// ValidateToken verifies the token signature, the token type and the standard
// claims against the supplied parameters, in this order, then projects the
// token claims onto a ClaimsPrincipal. A token whose type is not accepted fails
// with ErrTokenTypeNotAccepted.
// While parameters.RequireExpirationTime is set a token without exp fails
// with ErrTokenExpirationRequired.
func (h *SecurityTokenHandler) ValidateToken(
	token string,
	parameters *TokenValidationParameters,
) (*claims.ClaimsPrincipal, SecurityToken, error) {
	if parameters == nil {
		parameters = NewTokenValidationParameters()
	}

	parseOpts := make([]jwxjwt.ParseOption, 0, 4)
	if parameters.RequireSignedTokens {
		if err := checkValidAlgorithms(parameters.ValidAlgorithms); err != nil {
			return nil, nil, err
		}
		parseOpts = append(parseOpts, jwxjwt.WithKeyProvider(verificationKeys(parameters)))
	} else {
		parseOpts = append(parseOpts, jwxjwt.WithVerify(false))
	}
	// Claim validation is driven explicitly below so the lifetime toggle is
	// honored; keep it off during the parse itself.
	parseOpts = append(parseOpts, jwxjwt.WithValidate(false))

	parsed, err := jwxjwt.Parse([]byte(token), parseOpts...)
	if err != nil {
		return nil, nil, err
	}

	if err := checkTokenType(token, parameters); err != nil {
		return nil, nil, err
	}

	if err := h.validateClaims(parsed, parameters); err != nil {
		return nil, nil, err
	}

	if parameters.RequireExpirationTime {
		if _, ok := parsed.Expiration(); !ok {
			return nil, nil, ErrTokenExpirationRequired
		}
	}

	principal := principalFromToken(parsed)
	return principal, &validatedToken{token: parsed}, nil
}

// validateClaims applies issuer/audience checks always and the exp/nbf/iat
// checks only when the lifetime toggle is set. All checks delegate to jwx.
func (h *SecurityTokenHandler) validateClaims(
	token jwxjwt.Token,
	parameters *TokenValidationParameters,
) error {
	opts := make([]jwxjwt.ValidateOption, 0, 5)
	if parameters.Clock != nil {
		opts = append(opts, jwxjwt.WithClock(parameters.Clock))
	}
	if parameters.ValidIssuer != "" {
		opts = append(opts, jwxjwt.WithIssuer(parameters.ValidIssuer))
	}
	if parameters.ValidAudience != "" {
		opts = append(opts, jwxjwt.WithAudience(parameters.ValidAudience))
	}
	if parameters.ClockSkew > 0 {
		opts = append(opts, jwxjwt.WithAcceptableSkew(parameters.ClockSkew))
	}
	opts = append(opts, jwxjwt.WithTruncation(time.Second))
	opts = append(opts, presentOptions(parameters.ValidateOptions)...)

	if parameters.ValidateLifetime {
		return jwxjwt.Validate(token, opts...)
	}

	// Lifetime validation disabled: reset the default temporal validators
	// (exp/nbf/iat) while retaining issuer/audience/clock/skew constraints.
	opts = append(opts, jwxjwt.WithResetValidators(true))
	return jwxjwt.Validate(token, opts...)
}

// principalFromToken projects the token's claims onto a ClaimsPrincipal whose
// single identity is authenticated as the JWT bearer scheme. NameIdentifier
// comes from sub alone; a private claim of that name is left out.
func principalFromToken(token jwxjwt.Token) *claims.ClaimsPrincipal {
	identity := claims.NewClaimsIdentity(
		claims.WithAuthenticationType(AuthenticationScheme),
	)
	for _, name := range token.Keys() {
		switch name {
		case "iss", "sub", "aud", "exp", "nbf", "iat", "jti", claims.NameIdentifier:
			continue
		}
		var value any
		if err := token.Get(name, &value); err != nil {
			continue
		}
		identity.AddClaim(claims.NewClaim(
			claims.WithClaimType(name),
			claims.WithClaimValue(value),
		))
	}
	iss, _ := token.Issuer()
	addStandardClaim(identity, "iss", iss)
	sub, _ := token.Subject()
	addStandardClaim(identity, claims.NameIdentifier, sub)
	jti, _ := token.JwtID()
	addStandardClaim(identity, "jti", jti)
	aud, _ := token.Audience()
	for _, a := range aud {
		addStandardClaim(identity, "aud", a)
	}
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity))
}

func addStandardClaim(identity *claims.ClaimsIdentity, name, value string) {
	if value == "" {
		return
	}
	identity.AddClaim(claims.NewClaim(
		claims.WithClaimType(name),
		claims.WithClaimValue(value),
	))
}

// validatedToken adapts a validated jwx token to the SecurityToken face the
// handler reads for authentication properties.
type validatedToken struct {
	token jwxjwt.Token
}

func (t *validatedToken) ValidTo() time.Time   { exp, _ := t.token.Expiration(); return exp }
func (t *validatedToken) ValidFrom() time.Time { nbf, _ := t.token.NotBefore(); return nbf }

var (
	_ IssuedAtProvider   = (*validatedToken)(nil)
	_ expirationReporter = (*validatedToken)(nil)
)

// expiration reports the token's exp claim and whether it is present, so a
// present exp is recorded whatever its value.
func (t *validatedToken) expiration() (time.Time, bool) { return t.token.Expiration() }

// IssuedAt reports the token's iat claim and whether it is present.
func (t *validatedToken) IssuedAt() (time.Time, bool) { return t.token.IssuedAt() }
