// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/responses"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// endpointResult is the write-out contract shared by every handler result. A
// handler selects one result and lets it render the HTTP response, so a protocol
// error reaches the client through the result rather than as a Process error.
type endpointResult interface {
	Execute(w http.ResponseWriter, r *http.Request) error
}

// authorizeBaseHandler carries the shared authorize pipeline: it validates the
// gathered parameters against the current subject, asks the interaction stage
// what the request still needs, and turns that decision into a single result.
// Both the front-channel authorize entry and the post-interaction callback
// compose it.
type authorizeBaseHandler struct {
	validator   validators.AuthorizeRequestValidator
	interaction responses.AuthorizeInteractionResponseGenerator
	generator   responses.AuthorizeResponseGenerator
	session     services.UserSession
	logger      *slog.Logger
	// pushed consumes the pushed authorization request a response to the
	// client answers; nil while pushed authorization is not enabled.
	pushed PushedAuthorizationConsumer
}

// validate runs protocol validation of the request parameters against the
// current subject, in the phase the caller declares. A valid request that
// repeats a parameter fails with invalid_request.
func (h *authorizeBaseHandler) validate(ctx context.Context, values url.Values, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	return refuseRepeatedParameters(values, func() *validators_models.AuthorizeRequestValidationResult {
		return h.validator.Validate(ctx, values, h.session.GetUser(), phase)
	})
}

// dispatch maps a validated request plus any consent answer onto the result that
// expresses the request's next step. Error paths (validation or interaction)
// take precedence over interaction redirects, which take precedence over issuing
// the final authorization response. Every result that answers the client
// consumes the pushed authorization request it came from, see
// authorize_pushed_consumption.go.
func (h *authorizeBaseHandler) dispatch(ctx context.Context, validation *validators_models.AuthorizeRequestValidationResult, consent *messages.ConsentResponse) (endpointResult, error) {
	if validation.Error != nil {
		if err := validationFailure(validation); err != nil {
			return nil, err
		}
		h.logRefusal(ctx, validation.ValidatedRequest, validation.Error, validation.Description)
		return h.pushedErrorResult(ctx, validation.ValidatedRequest, validation.Error, validation.Description)
	}

	request := validation.ValidatedRequest
	interaction := h.interaction.Handle(ctx, request, consent)
	switch {
	case errors.Is(interaction.Error, responses_models.ErrInteractionUnavailable):
		return nil, fmt.Errorf("authorize interaction: %w", interaction.Error)
	case interaction.IsError():
		return h.pushedErrorResult(ctx, request, interaction.Error, interaction.ErrorDescription)
	case interaction.IsLogin:
		return results.NewLoginPageResult(request), nil
	case interaction.IsConsent:
		return results.NewConsentPageResult(request), nil
	case interaction.IsRedirect():
		return results.NewCustomRedirectResult(request, interaction.RedirectUrl), nil
	}

	if refused, err := h.consumePushedBeforeIssue(ctx, request); refused != nil || err != nil {
		return refused, err
	}
	if refused := h.refuseIncompatibleResources(request); refused != nil {
		return refused, nil
	}
	response, err := h.generator.Create(ctx, request)
	if errors.Is(err, wicket.AuthorizeErrorsInvalidTarget) {
		return results.NewAuthorizeClientErrorResult(h.errorResult(request, wicket.AuthorizeErrorsInvalidTarget, "").Response), nil
	}
	if err != nil {
		// A generator failure is surfaced to the client through the authorize
		// result: safe errors return to the client, everything else renders the
		// error page. This keeps a failed response from reaching the hosting
		// middleware as an internal server error. Neither tells the host the
		// reason, so it is logged here.
		if h.logger != nil {
			h.logger.Log(ctx, storeerr.Level(ctx, err), "the authorization response could not be created",
				slog.String("clientId", request.ClientId), slog.Any("error", err), storeerr.Elapsed(ctx))
		}
		return h.pushedErrorResult(ctx, request, err, "")
	}
	return results.NewAuthorizeResult(response), nil
}

// logRefusal logs why request is refused before any response is issued. The
// browser is sent to the error page of the host, so the client never learns
// the reason. A nil request names no client.
func (h *authorizeBaseHandler) logRefusal(ctx context.Context, request *validators_models.ValidatedAuthorizeRequest, err error, description string) {
	if h.logger == nil {
		return
	}
	clientId := ""
	if request != nil {
		clientId = request.ClientId
	}
	h.logger.InfoContext(ctx, "authorization request refused",
		slog.String("clientId", clientId),
		slog.Any("error", err),
		slog.String("description", description))
}

// validationFailure reports a validation result that failed on server
// infrastructure (server_error) as a Process error, so the hosting middleware
// answers it with its fixed 500 response instead of a protocol error, and the
// pushed authorization request it came from is not consumed. The error names
// only the protocol code: a client load failure is logged by the validator
// with its detail, any other server_error result reaches the middleware log
// only as this error.
func validationFailure(validation *validators_models.AuthorizeRequestValidationResult) error {
	if validation != nil && errors.Is(validation.Error, wicket.AuthorizeErrorsServerError) {
		return fmt.Errorf("authorize request validation failed: %w", wicket.AuthorizeErrorsServerError)
	}
	return nil
}

// errorResult wraps a protocol error in an authorize result. For a validated
// request it carries the issuer identification (RFC 9207 §2), emitted only when
// EmitIssuerIdentificationResponseParameter is on, and, for an OpenID request
// tied to a session, derives the session_state so the client can still observe
// session changes on the error response.
func (h *authorizeBaseHandler) errorResult(request *validators_models.ValidatedAuthorizeRequest, err error, description string) *results.AuthorizeResult {
	response := responses_models.NewAuthorizeResponse()
	response.Request = request
	response.Error = err
	response.ErrorDescription = description
	if request != nil {
		response.Issuer = request.IssuerName
		response.SessionState = request.GenerateSessionStateValue()
	}
	return results.NewAuthorizeResult(response)
}
