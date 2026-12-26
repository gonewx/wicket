// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/handlers/results"
)

// defaultBearerChallenge is the scheme of the bearer challenge when
// Options.Challenge is empty.
const defaultBearerChallenge = "Bearer"

// bearerErrorInvalidToken is the only error code the bearer challenge sends.
const bearerErrorInvalidToken = "invalid_token"

// bearerErrorDescriptions maps authentication failures, matched with
// errors.Is in this order, to the fixed error_description of the bearer
// challenge. The validator's own error text is never sent.
var bearerErrorDescriptions = []struct {
	err         error
	description string
}{
	{ErrTokenTypeNotAccepted, "The token type is not accepted"},
	{ErrTokenExpirationRequired, "The token has no expiration time"},
	{jwxjwt.TokenExpiredError(), "The token expired"},
	{jwxjwt.TokenNotYetValidError(), "The token is not valid yet"},
	{jwxjwt.InvalidIssuerError(), "The token issuer is invalid"},
	{jwxjwt.InvalidAudienceError(), "The token audience is invalid"},
}

// bearerErrorDescription returns the fixed description of an authentication
// failure, empty when none applies.
func bearerErrorDescription(err error) string {
	for _, entry := range bearerErrorDescriptions {
		if errors.Is(err, entry.err) {
			return entry.description
		}
	}
	return ""
}

// handleBearerChallenge answers a challenge while DPoP validation is off.
// The OnChallenge event is raised first; when it handles the response
// nothing is written. A token refused by Options.RejectDPoPBoundBearerTokens
// is then answered 401 Bearer realm="wicket", error="invalid_token" with the
// bearer cache headers; otherwise the answer is the bare 401, carrying the
// bearer challenge of RFC 6750 while Options.IncludeBearerChallenge is set.
// The authentication is consulted only while RejectDPoPBoundBearerTokens is
// set, or IncludeBearerChallenge and IncludeErrorDetails both are; otherwise
// ChallengeContext.Error stays nil.
func (h *Handler) handleBearerChallenge(properties *auth.Properties) error {
	options := h.Options
	details := options.IncludeBearerChallenge && options.IncludeErrorDetails
	ctx := NewChallengeContext(h.Request(), h.Response(), h.Scheme, options, properties)

	bindingRefused := false
	if options.RejectDPoPBoundBearerTokens || details {
		result, err := h.Authenticate()
		switch {
		case err != nil:
			ctx.Error = err
		case result != nil:
			ctx.Error = result.Failure
			bindingRefused = options.RejectDPoPBoundBearerTokens && errors.Is(result.Failure, ErrDPoPTokenBinding)
		}
	}
	if details && ctx.Error != nil {
		ctx.ErrorDescription = bearerErrorDescription(ctx.Error)
	}

	if h.raiseChallenge(ctx) {
		return nil
	}

	if bindingRefused {
		return results.NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidToken, "").Execute(h.Response(), h.Request())
	}
	if options.IncludeBearerChallenge {
		h.Response().Header().Set("WWW-Authenticate", bearerChallengeHeader(options, ctx))
	}
	return h.Handler.HandleChallenge(properties)
}

// raiseChallenge raises the OnChallenge event and reports whether the
// application handled the response. An event error is logged by type only
// and the challenge goes on as if the event had not handled it.
func (h *Handler) raiseChallenge(ctx *ChallengeContext) bool {
	if err := h.Events().Challenge(ctx); err != nil {
		h.logEventFailure("JWT bearer OnChallenge event failed; sending the default challenge", err)
		return false
	}
	return ctx.Handled
}

// HandleForbidden answers a forbidden request. The OnForbidden event is
// raised first; when it handles the response nothing is written, otherwise
// the answer is the bare 403. An event error is logged by type only and the
// 403 is still written.
func (h *Handler) HandleForbidden(properties *auth.Properties) error {
	ctx := NewForbiddenContext(h.Request(), h.Response(), h.Scheme, h.Options)
	ctx.SetProperties(properties)
	if err := h.Events().Forbidden(ctx); err != nil {
		h.logEventFailure("JWT bearer OnForbidden event failed; sending the default forbidden response", err)
	} else if ctx.Handled {
		return nil
	}
	return h.Handler.HandleForbidden(properties)
}

// HandleResponse tells the handler the application wrote the forbidden
// response itself.
func (c *ForbiddenContext) HandleResponse() {
	c.Handled = true
}

// logEventFailure logs an event error by its type, never its text.
func (h *Handler) logEventFailure(message string, err error) {
	if h.Logger == nil {
		return
	}
	h.Logger.Warn(message, slog.String("error_type", fmt.Sprintf("%T", err)))
}

// bearerChallengeHeader builds the WWW-Authenticate value of the bearer
// challenge from the context as the OnChallenge event left it. The error
// parameter appears only while IncludeErrorDetails is set and the context
// carries an error; error_description and error_uri appear only along with
// it, when not empty and made of the characters RFC 6749 section 5.2 allows.
func bearerChallengeHeader(options *Options, ctx *ChallengeContext) string {
	scheme := strings.TrimSpace(options.Challenge)
	if scheme == "" {
		scheme = defaultBearerChallenge
	}

	// RFC 6750 section 3: error_description and error_uri qualify the error
	// parameter, so they are sent only along with it.
	if !options.IncludeErrorDetails || ctx.Error == nil {
		return scheme
	}
	params := make([]string, 0, 3)
	params = append(params, "error="+quoteChallengeValue(bearerErrorInvalidToken))
	if ctx.ErrorDescription != "" && validChallengeValue(ctx.ErrorDescription) {
		params = append(params, "error_description="+quoteChallengeValue(ctx.ErrorDescription))
	}
	if ctx.ErrorUri != "" && validChallengeValue(ctx.ErrorUri) {
		params = append(params, "error_uri="+quoteChallengeValue(ctx.ErrorUri))
	}

	separator := " "
	if strings.ContainsAny(scheme, " \t") {
		// The scheme already carries parameters (Bearer realm="api").
		separator = ", "
	}
	return scheme + separator + strings.Join(params, ", ")
}

// validChallengeValue reports whether every byte of value lies in the set
// RFC 6749 section 5.2 allows for error_description and error_uri:
// %x20-21 / %x23-5B / %x5D-7E.
func validChallengeValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// quoteChallengeValue renders value as an RFC 9110 quoted-string.
func quoteChallengeValue(value string) string {
	var b strings.Builder
	b.Grow(len(value) + 2)
	b.WriteByte('"')
	for i := 0; i < len(value); i++ {
		if c := value[i]; c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(value[i])
	}
	b.WriteByte('"')
	return b.String()
}
