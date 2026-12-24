// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package jwt

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/core"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
)

const (
	HeaderValueNoCache        = "no-cache"
	HeaderValueNoCacheNoStore = "no-cache,no-store"
	HeaderValueEpocDate       = "Thu, 01 Jan 1970 00:00:00 GMT"
	SessionIdClaim            = "Microsoft.AspNetCore.Authentication.Cookies-SessionId"
)

type Handler struct {
	*core.Handler[*Options]

	// config *openid.OpenIdConnectConfig
}

func NewHandler(
	// ctxAccessor accessor.HttpContextAccessor,
	optionsMonitor optspkg.OptionsMonitor[*Options],
	logger *slog.Logger,
	clock services.SystemClock,
) *Handler {
	h := &Handler{}

	h.Handler = core.NewHandler(optionsMonitor, logger, clock, h).(*core.Handler[*Options])

	return h
}

// Events returns the events instance the handler raises during processing,
// giving the application control at certain points. If the configured events
// value is nil or not a *Events, the default no-op events are returned and,
// when a value of another type was configured, a warning is logged.
func (h *Handler) Events() *Events {
	if events, ok := h.Handler.Events.(*Events); ok && events != nil {
		return events
	}
	if h.Handler.Events != nil && h.Logger != nil {
		h.Logger.Warn("JWT bearer events misconfigured: expected a non-nil *jwt.Events; falling back to default events",
			slog.String("type", fmt.Sprintf("%T", h.Handler.Events)))
	}
	return NewEvents()
}

func (h *Handler) SetEvents(e *Events) {
	h.Handler.Events = e
}

// CreateEvents Creates a new instance of the events instance.
func (h *Handler) CreateEvents() any {
	return NewEvents()
}

// HandleAuthenticate Searches the 'Authorization' header for a 'Bearer' token. If the 'Bearer' token is found, it is validated using TokenValidationParameters set in the options.
func (h *Handler) HandleAuthenticate() (*auth.Result, error) {
	token := ""

	r, w := h.Request(), h.Response()

	// Resolve the events once per authentication so a misconfiguration is
	// reported a single time per request.
	events := h.Events()

	// Give application opportunity to find from a different location, adjust, or reject token
	messageReceivedContext := NewMessageReceivedContext(r, w, h.Scheme, h.Options)

	// event can set the token
	err := events.MessageReceived(messageReceivedContext)
	if err != nil {
		return nil, err
	}

	if messageReceivedContext.Result != nil {
		return messageReceivedContext.Result, nil
	}

	// If application retrieved token from somewhere else, use that.
	token = strings.TrimSpace(messageReceivedContext.Token)

	token, presentation, dpopResult := h.dpopPresentation(r, token)
	if dpopResult != nil {
		return dpopResult, nil
	}

	if strings.TrimSpace(token) == "" {
		authorization := r.Header.Get("Authorization")

		// If no authorization header found, nothing to process further
		if strings.TrimSpace(authorization) == "" {
			return auth.NoResult(), nil
		}

		if strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
			token = strings.TrimSpace(authorization[len("bearer "):])
		}

		// If no token found, no further work possible
		if strings.TrimSpace(token) == "" {
			return auth.NoResult(), nil
		}
	}

	if dpopResult := h.dpopRequired(presentation, token); dpopResult != nil {
		return dpopResult, nil
	}

	//Note: Don't use configuration manager

	// Wire the injected clock into the validation parameters when the caller left
	// it unset, so lifetime checks honor the same clock as the rest of the auth
	// stack rather than jwx's wall clock. A shallow copy keeps the shared options
	// singleton unmutated across concurrent requests.
	validationParameters := h.Options.TokenValidationParameters
	if validationParameters != nil && validationParameters.Clock == nil && h.Clock != nil {
		effective := *validationParameters
		effective.Clock = h.Clock
		validationParameters = &effective
	}

	// Options.Audience stands in for a ValidAudience left empty, again on a copy.
	if h.Options.Audience != "" && (validationParameters == nil || validationParameters.ValidAudience == "") {
		effective := NewTokenValidationParameters()
		if validationParameters != nil {
			*effective = *validationParameters
		} else {
			effective.Clock = h.Clock
		}
		effective.ValidAudience = h.Options.Audience
		validationParameters = effective
	}

	// lastErr records the most recent genuine validation failure so it can be
	// reported instead of the generic "no validator" message.
	var lastErr error
	for _, validator := range h.Options.SecurityTokenValidators {
		if validator == nil {
			continue
		}
		if !validator.CanReadToken(token) {
			continue
		}

		principal, validatedToken, err := validator.ValidateToken(token, validationParameters)
		if err != nil {
			h.Logger.Debug("validator.ValidateToken failed: ", slog.String("err", err.Error()))
			lastErr = err
			continue
		}

		if principal == nil {
			return auth.NoResult(), nil
		}

		if isNilSecurityToken(validatedToken) {
			lastErr = ErrMissingSecurityToken
			continue
		}

		if validationParameters != nil && validationParameters.RequireExpirationTime {
			if _, ok := tokenExpiration(validatedToken); !ok {
				lastErr = ErrTokenExpirationRequired
				continue
			}
		}

		if err := h.certificateBindingError(r, validatedToken); err != nil {
			return auth.Fail(err), nil
		}

		if dpopResult := h.dpopBinding(r, presentation, validatedToken); dpopResult != nil {
			return dpopResult, nil
		}

		if bindingResult := h.boundBearerRejection(validatedToken); bindingResult != nil {
			return bindingResult, nil
		}

		tokenValidatedContext := NewTokenValidatedContext(r, w, h.Scheme, h.Options)
		tokenValidatedContext.SetSecurityToken(validatedToken)
		tokenValidatedContext.Principal = principal

		if expires, ok := tokenExpiration(validatedToken); ok {
			tokenValidatedContext.Properties().SetExpires(&expires)
		}
		if provider, ok := validatedToken.(IssuedAtProvider); ok {
			if issued, ok := provider.IssuedAt(); ok {
				tokenValidatedContext.Properties().SetIssued(&issued)
			}
		}

		// A rejection from the application ends authentication; the remaining
		// validators are not consulted.
		if err := events.TokenValidated(tokenValidatedContext); err != nil {
			return auth.Fail(err), nil
		}

		if tokenValidatedContext.Result != nil {
			return tokenValidatedContext.Result, nil
		}

		if h.Options.SaveToken {
			_ = auth.StoreTokens(
				tokenValidatedContext.Properties(),
				[]*auth.Token{
					{
						Name:  "access_token",
						Value: token,
					},
				},
			)
		}

		tokenValidatedContext.Success()
		return tokenValidatedContext.Result, nil
	}

	if lastErr != nil {
		failedContext := NewFailedContext(r, w, h.Scheme, h.Options)
		failedContext.Error = lastErr

		if err := events.ValidatePrincipal(failedContext); err != nil {
			return nil, err
		}

		if failedContext.Result != nil {
			return failedContext.Result, nil
		}

		return auth.Fail(lastErr), nil
	}

	return auth.Fail(fmt.Errorf("No SecurityTokenValidator available for token.")), nil
}

// expirationReporter is the package-private face of a SecurityToken that can
// tell an absent exp claim apart from one that is present.
type expirationReporter interface {
	expiration() (time.Time, bool)
}

// tokenExpiration reports the expiry to record in the authentication
// properties and whether one should be recorded at all. Tokens that report exp
// presence are trusted on that; any other SecurityToken follows the public
// contract that an absent claim reads as the zero time.
func tokenExpiration(token SecurityToken) (time.Time, bool) {
	if reporter, ok := token.(expirationReporter); ok {
		return reporter.expiration()
	}
	validTo := token.ValidTo()
	return validTo, !validTo.IsZero()
}
