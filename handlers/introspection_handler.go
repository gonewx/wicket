// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
)

// IntrospectionHandler serves RFC 7662 token introspection for authenticated APIs.
//
// A handler that holds options enforces Endpoints.EnableIntrospectionEndpoint:
// while the switch is off it answers 404 to every request. A handler without
// options does not look at the switch and always serves.
//
// A resource server that asks for application/token-introspection+jwt in the
// Accept header receives the introspection result as a signed JWT (RFC 9701)
// once the handler was given signing material through ServeSignedResponses;
// the composition root always does so. A handler built directly with
// NewIntrospectionHandler or NewIntrospectionHandlerWithOptions and never
// given that material answers with JSON, which RFC 9701 permits for a server
// that does not support signed responses.
//
// A token is inactive to an API resource with RequireResourceGap unless its
// audience names that resource, and to any other API resource the audience
// does not name when it names one with RequireResourceGap. The second check
// needs a resource store. The composition root sets it; a host that builds the
// handler itself has to call SetAudienceResourceStore, or the audience is not
// checked for isolated API resources. Each such handler logs a single warning
// about it, and none when its logger is nil.
type IntrospectionHandler struct {
	apiValidator     validators.ApiSecretValidator
	requestValidator validators.IntrospectionRequestValidator
	generator        responses.IntrospectionResponseGenerator
	options          *config_options.WicketOptions
	logger           *slog.Logger

	// signing is set by ServeSignedResponses; nil answers with JSON only.
	signing *introspectionSigning

	// audienceResources is set by SetAudienceResourceStore; nil leaves the
	// audience unchecked for isolated API resources other than the caller.
	audienceResources storage.ResourceStore
	// audienceUnchecked guards the one warning about a missing store.
	audienceUnchecked sync.Once
}

// NewIntrospectionHandler builds an introspection handler that holds no
// options. It does not enforce Endpoints.EnableIntrospectionEndpoint and serves
// whatever the switch says; use NewIntrospectionHandlerWithOptions for a
// handler that honors the switch.
//
// Call SetAudienceResourceStore on the handler. Without it, it does not check
// the audience of a token for isolated API resources; it logs one warning
// about that, and none when logger is nil.
//
// Deprecated: Use NewIntrospectionHandlerWithOptions, which enforces
// Endpoints.EnableIntrospectionEndpoint.
func NewIntrospectionHandler(
	apiValidator validators.ApiSecretValidator,
	requestValidator validators.IntrospectionRequestValidator,
	generator responses.IntrospectionResponseGenerator,
	logger *slog.Logger,
) *IntrospectionHandler {
	return NewIntrospectionHandlerWithOptions(apiValidator, requestValidator, generator, nil, logger)
}

// NewIntrospectionHandlerWithOptions builds an introspection handler that holds
// options and enforces Endpoints.EnableIntrospectionEndpoint: while the switch
// is off the handler answers 404 to every request. The switch is read on each
// request. Nil options leave the endpoint on.
//
// Call SetAudienceResourceStore on the handler. Without it, it does not check
// the audience of a token for isolated API resources; it logs one warning
// about that, and none when logger is nil.
func NewIntrospectionHandlerWithOptions(
	apiValidator validators.ApiSecretValidator,
	requestValidator validators.IntrospectionRequestValidator,
	generator responses.IntrospectionResponseGenerator,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *IntrospectionHandler {
	return &IntrospectionHandler{
		apiValidator:     apiValidator,
		requestValidator: requestValidator,
		generator:        generator,
		options:          options,
		logger:           logger,
	}
}

func (h *IntrospectionHandler) Process(w http.ResponseWriter, r *http.Request) error {
	// A switched-off endpoint answers as if it did not exist, whatever the
	// request looks like, and before anything of the request is read.
	if h.options != nil && !h.options.Endpoints.EnableIntrospectionEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}
	if r.Method != http.MethodPost {
		return results.NewMethodNotAllowedResult(http.MethodPost).Execute(w, r)
	}
	if !extensions.HasApplicationFormContentType(r) {
		return results.NewStatusCodeResult(http.StatusUnsupportedMediaType).Execute(w, r)
	}
	if err := r.ParseForm(); err != nil {
		return results.NewBadRequestResult(wicket.TokenErrorsInvalidRequest, "").Execute(w, r)
	}
	// Checked before the caller is authenticated, so that a caller whose
	// credentials are in the URL learns the reason. The answer says nothing
	// about the token.
	if description := parameterInUrl(r, introspectionParameters); description != "" {
		return results.NewBadRequestResult(wicket.TokenErrorsInvalidRequest, description).Execute(w, r)
	}
	if description := repeatedParameter(r.PostForm, introspectionParameters); description != "" {
		return results.NewBadRequestResult(wicket.TokenErrorsInvalidRequest, description).Execute(w, r)
	}

	apiResult := h.apiValidator.Validate(r)
	if apiResult != nil && errors.Is(apiResult.Error, clientassertion.ErrAuthenticationUnavailable) {
		writeClientAuthenticationUnavailable(w)
		return nil
	}
	if apiResult == nil || apiResult.Error != nil {
		// RFC 7662 protects the endpoint itself: a caller that cannot
		// authenticate as an API must not learn anything about tokens. The
		// answer is always 401, and RFC 9110 §15.5.2 requires a 401 to carry
		// a challenge, so a request without an Authorization header gets the
		// Basic one.
		challenge := authorizationChallenge(r)
		if challenge == "" {
			challenge = basicChallenge
		}
		return results.NewClientAuthenticationErrorResult(challenge).Execute(w, r)
	}

	validationResult, err := h.requestValidator.Validate(r.Context(), r.Form, apiResult.Resource)
	if err != nil {
		return fmt.Errorf("validate introspection request: %w", err)
	}
	if validationResult.Error != nil {
		return results.NewBadRequestResult(validationResult.Error, validationResult.Description).Execute(w, r)
	}

	// The caller is the API resource that authenticated, whatever the request
	// validator reports.
	if api := apiResult.Resource; api != nil && validationResult.IsActive {
		allowed, err := h.audienceAllows(r.Context(), api, validationResult.Claims)
		if err != nil {
			return err
		}
		if !allowed {
			validationResult = h.refuseIntrospection(api, validationResult)
		}
	}

	introspection := h.generator.Handle(r.Context(), validationResult)
	if h.signing != nil && acceptsIntrospectionJwt(r.Header.Values("Accept")) {
		signed, err := h.signing.sign(r.Context(), apiResourceName(validationResult.Api), introspection)
		if err != nil {
			return err
		}
		return results.NewIntrospectionJwtResult(signed).Execute(w, r)
	}
	return results.NewIntrospectionResult(introspection).Execute(w, r)
}
