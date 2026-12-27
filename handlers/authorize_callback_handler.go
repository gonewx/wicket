// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
)

// AuthorizeCallbackHandler resumes an authorize request after the user returns
// from an interactive login or consent page. It recovers the original
// parameters, replays them through the shared pipeline together with any stored
// consent answer, and consumes that answer once it has been applied.
//
// A handler that holds options enforces Endpoints.EnableAuthorizeEndpoint, the
// switch it shares with the authorize endpoint: while the switch is off it
// answers 404 to every request and leaves any stored consent answer untouched.
// A handler without options does not look at the switch and always serves.
//
// A handler that holds options also honors UserInteraction.ConsentAnswerLifetime:
// a stored consent answer older than the lifetime is discarded and the request
// resumes as if no answer had been given, which normally leads back to the
// consent page. The current time comes from the clock installed with SetClock,
// or from the system time when none is installed. A handler without options
// never expires an answer.
type AuthorizeCallbackHandler struct {
	base       authorizeBaseHandler
	consent    storage.ConsentMessageStore
	parameters storage.AuthorizationParametersMessageStore
	options    *config_options.WicketOptions
	clock      services.SystemClock
}

// NewAuthorizeCallbackHandler builds an authorize callback handler that holds
// no options. It does not enforce Endpoints.EnableAuthorizeEndpoint and serves
// whatever the switch says; use NewAuthorizeCallbackHandlerWithOptions for a
// handler that honors the switch.
//
// Deprecated: Use NewAuthorizeCallbackHandlerWithOptions, which enforces
// Endpoints.EnableAuthorizeEndpoint.
func NewAuthorizeCallbackHandler(
	validator validators.AuthorizeRequestValidator,
	interaction responses.AuthorizeInteractionResponseGenerator,
	generator responses.AuthorizeResponseGenerator,
	session services.UserSession,
	consent storage.ConsentMessageStore,
	parameters storage.AuthorizationParametersMessageStore,
	logger *slog.Logger,
) *AuthorizeCallbackHandler {
	return NewAuthorizeCallbackHandlerWithOptions(validator, interaction, generator, session, consent, parameters, nil, logger)
}

// NewAuthorizeCallbackHandlerWithOptions builds an authorize callback handler
// that holds options and enforces Endpoints.EnableAuthorizeEndpoint: while the
// switch is off the handler answers 404 to every request. The switch is read on
// each request. Nil options leave the endpoint on.
func NewAuthorizeCallbackHandlerWithOptions(
	validator validators.AuthorizeRequestValidator,
	interaction responses.AuthorizeInteractionResponseGenerator,
	generator responses.AuthorizeResponseGenerator,
	session services.UserSession,
	consent storage.ConsentMessageStore,
	parameters storage.AuthorizationParametersMessageStore,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *AuthorizeCallbackHandler {
	return &AuthorizeCallbackHandler{
		base: authorizeBaseHandler{
			validator:   validator,
			interaction: interaction,
			generator:   generator,
			session:     session,
			logger:      logger,
		},
		consent:    consent,
		parameters: parameters,
		options:    options,
	}
}

// SetPushedAuthorizationConsumer installs the consumer of pushed
// authorization requests of an assembly with pushed authorization enabled.
func (h *AuthorizeCallbackHandler) SetPushedAuthorizationConsumer(consumer PushedAuthorizationConsumer) {
	h.base.pushed = consumer
}

// SetClock installs the clock the handler judges the age of a consent answer
// against. Without a clock the handler uses the system time.
func (h *AuthorizeCallbackHandler) SetClock(clock services.SystemClock) {
	h.clock = clock
}

func (h *AuthorizeCallbackHandler) Process(w http.ResponseWriter, r *http.Request) error {
	// A switched-off endpoint answers as if it did not exist, whatever the
	// request looks like, and before anything of the request is read.
	if h.options != nil && !h.options.Endpoints.EnableAuthorizeEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}
	if r.Method != http.MethodGet {
		return results.NewMethodNotAllowedResult(http.MethodGet).Execute(w, r)
	}
	result, err := h.result(r)
	if err != nil {
		return err
	}
	return result.Execute(w, r)
}

// result recovers the original parameters, loads any consent answer for the
// current subject, and replays the shared pipeline. A consumed answer is deleted
// so a replayed callback cannot reuse it. An expired answer is deleted as well
// and the pipeline resumes without an answer.
func (h *AuthorizeCallbackHandler) result(r *http.Request) (endpointResult, error) {
	values, err := h.recoverParameters(r)
	if err != nil {
		return nil, err
	}
	if values == nil {
		if h.base.logger != nil {
			h.base.logger.Info("The stored authorization request was not found; it may have expired")
		}
		return h.base.errorResult(nil, wicket.AuthorizeErrorsInvalidRequest, "The stored authorization request was not found"), nil
	}
	key := consentRequestKey(h.base.session.GetUser(), values)

	message, err := h.consent.Read(r.Context(), key)
	if err != nil {
		return nil, storeerr.Wrap("read consent message", err)
	}

	validation := h.base.validate(r.Context(), values, validators.AuthorizeRequestPhaseInteractionReturn)
	if err := validationFailure(validation); err != nil {
		// A server-side validation failure keeps the consent answer and the
		// pushed request for a retry of the same callback.
		return nil, err
	}

	if message != nil && h.consentAnswerExpired(message) {
		// An expired answer is treated as no answer at all: it is discarded and
		// the request resumes exactly as if the user had not answered yet.
		_ = h.consent.Delete(r.Context(), key)
		message = nil
	}

	if message != nil && message.Data == nil {
		// The consent message exists but carries no answer: the callback cannot
		// complete, so it fails to the error page and the empty message is
		// discarded.
		_ = h.consent.Delete(r.Context(), key)
		return h.base.pushedErrorResult(r.Context(), validation.ValidatedRequest, wicket.AuthorizeErrorsInvalidRequest, "")
	}

	var answer *messages.ConsentResponse
	if message != nil {
		answer = message.Data
	}

	result, err := h.base.dispatch(r.Context(), validation, answer)
	if err != nil {
		return nil, err
	}
	if message != nil {
		// The consent answer is one-time; once applied it is removed.
		_ = h.consent.Delete(r.Context(), key)
	}
	return result, nil
}

// consentAnswerExpired reports whether message is past the configured
// consent answer lifetime. The answer expires at Created plus the lifetime,
// that instant included. An answer created in the future has not expired; an
// answer without a Created time has expired whenever a lifetime is set.
func (h *AuthorizeCallbackHandler) consentAnswerExpired(message *messages.Message[*messages.ConsentResponse]) bool {
	if h.options == nil || h.options.UserInteraction == nil {
		return false
	}
	lifetime := h.options.UserInteraction.ConsentAnswerLifetime
	if lifetime <= 0 {
		return false
	}
	if message.Created == 0 {
		return true
	}
	now := time.Now()
	if h.clock != nil {
		now = h.clock.Now()
	}
	return !now.Before(time.Unix(message.Created, 0).Add(lifetime))
}

// recoverParameters restores the original authorize parameters. When an
// authorization-parameters store is configured the callback carries a stored
// handle; otherwise the parameters travel inline on the callback query string.
// A callback that carries no handle keeps its inline parameters even when a
// store is configured — reading an empty handle could otherwise yield an
// empty-but-valid message that silently blanks the real parameters.
//
// It returns nil when the store does not know the handle. A store that fails
// is a server error, so the same callback can be retried.
func (h *AuthorizeCallbackHandler) recoverParameters(r *http.Request) (url.Values, error) {
	values := r.URL.Query()
	if h.parameters == nil {
		return values, nil
	}
	storeId := values.Get(wicket.AuthorizationParamsStoreMessageStoreIdParameterName)
	if storeId == "" {
		return values, nil
	}
	message, err := h.parameters.Read(r.Context(), storeId)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, storeerr.Wrap("read authorization parameters message", err)
	}
	if err != nil || message == nil || len(message.Data) == 0 {
		return nil, nil
	}
	return message.Data, nil
}

// consentRequestKey derives the stable storage key for a subject's consent
// answer from the subject identifier and the request parameters, so the page
// that records the answer and the callback that consumes it agree on the key.
func consentRequestKey(subject *claims.ClaimsPrincipal, values url.Values) string {
	subjectId := ""
	if subject != nil {
		subjectId = extensions.GetSubjectIdFromPrincipal(subject)
	}
	return storage.ConsentMessageKey(subjectId, values)
}
