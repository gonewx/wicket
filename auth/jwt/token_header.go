// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
)

// ErrTokenTypeNotAccepted reports a token whose typ header is not accepted,
// see TokenValidationParameters.ValidTypes. The text of the error the handler
// reports names the type, the reason and what to change.
var ErrTokenTypeNotAccepted = errors.New("jwt: the token type is not accepted")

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
	message, err := jws.Parse([]byte(strings.TrimSpace(token)), jws.WithCompact())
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
// InitializeHandler replaced them by a copy for the request.
func (h *Handler) loadedOptions() *Options {
	if h.Options != nil && h.Options.TokenValidationParameters != nil && h.Options.TokenValidationParameters.loaded != nil {
		return h.Options.TokenValidationParameters.loaded
	}
	return h.Options
}
