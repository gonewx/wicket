// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/validators"
)

// BackchannelAuthenticationHandler serves the CIBA backchannel authentication
// endpoint.
//
// A handler that holds options enforces
// Endpoints.EnableBackchannelAuthenticationEndpoint: while the switch is off it
// answers 404 to every request. A handler without options does not look at the
// switch and always serves.
//
// Past the switch, every handler answers a request that is not a POST with 405
// and Allow: POST, and a POST whose body is not
// application/x-www-form-urlencoded with 415. Both are answered before the
// form is parsed and before the client is authenticated.
type BackchannelAuthenticationHandler struct {
	clientValidator  validators.ClientSecretValidator
	requestValidator validators.BackchannelAuthenticationRequestValidator
	options          *config_options.WicketOptions
}

// NewBackchannelAuthenticationHandler builds a backchannel authentication
// handler that holds no options. It does not enforce
// Endpoints.EnableBackchannelAuthenticationEndpoint and serves whatever the
// switch says; use NewBackchannelAuthenticationHandlerWithOptions for a handler
// that honors the switch.
//
// Deprecated: Use NewBackchannelAuthenticationHandlerWithOptions, which
// enforces Endpoints.EnableBackchannelAuthenticationEndpoint.
func NewBackchannelAuthenticationHandler(clientValidator validators.ClientSecretValidator, requestValidator validators.BackchannelAuthenticationRequestValidator) *BackchannelAuthenticationHandler {
	return NewBackchannelAuthenticationHandlerWithOptions(clientValidator, requestValidator, nil)
}

// NewBackchannelAuthenticationHandlerWithOptions builds a backchannel
// authentication handler that holds options and enforces
// Endpoints.EnableBackchannelAuthenticationEndpoint: while the switch is off
// the handler answers 404 to every request. The switch is read on each request.
// Nil options leave the endpoint on.
func NewBackchannelAuthenticationHandlerWithOptions(
	clientValidator validators.ClientSecretValidator,
	requestValidator validators.BackchannelAuthenticationRequestValidator,
	options *config_options.WicketOptions,
) *BackchannelAuthenticationHandler {
	return &BackchannelAuthenticationHandler{
		clientValidator:  clientValidator,
		requestValidator: requestValidator,
		options:          options,
	}
}

func (h *BackchannelAuthenticationHandler) Process(w http.ResponseWriter, r *http.Request) error {
	// A switched-off endpoint answers as if it did not exist, whatever the
	// request looks like, and before anything of the request is read.
	if h.options != nil && !h.options.Endpoints.EnableBackchannelAuthenticationEndpoint {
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
	if description := parameterInUrl(r, backchannelAuthenticationParameters, wicket.BackchannelAuthenticationRequestResource); description != "" {
		return results.NewBadRequestResult(wicket.TokenErrorsInvalidRequest, description).Execute(w, r)
	}
	if description := repeatedBackchannelParameter(r.PostForm); description != "" {
		return results.NewBadRequestResult(wicket.TokenErrorsInvalidRequest, description).Execute(w, r)
	}
	clientResult := h.clientValidator.Validate(r)
	if clientResult != nil && errors.Is(clientResult.Error, clientassertion.ErrAuthenticationUnavailable) {
		writeClientAuthenticationUnavailable(w)
		return nil
	}
	// CIBA Core §13 answers client authentication failures with RFC 6749
	// §5.2 invalid_client, exactly as the revocation endpoint does.
	if clientResult == nil || clientResult.Error != nil || clientResult.Client == nil {
		return results.NewClientAuthenticationErrorResult(authorizationChallenge(r)).Execute(w, r)
	}
	result := h.requestValidator.Validate(r.Context(), r.Form, clientResult.Client)
	// A replay registry failure decides nothing about the request; it is
	// answered with the fixed server error, never with the error text.
	if errors.Is(result.Error, validators.ErrRequestObjectReplayUnavailable) {
		writeClientAuthenticationUnavailable(w)
		return nil
	}
	// A server-side failure (a resource store failure, a failure to store
	// the backchannel authentication request, to generate its request id or
	// to send its ping notification) is not the client's fault: it reaches
	// the hosting middleware, which answers its fixed 500 response; the
	// detail was logged by the validator.
	if errors.Is(result.Error, wicket.AuthorizeErrorsServerError) {
		return fmt.Errorf("validate backchannel authentication request: %w", wicket.AuthorizeErrorsServerError)
	}
	if result.Error != nil {
		return results.NewBadRequestResult(result.Error, result.Description).Execute(w, r)
	}
	results.HttpRespSetNoCache(w)
	response := map[string]any{
		"auth_req_id": result.Request.RequestId,
		"expires_in":  result.ExpiresIn,
	}
	if result.Interval > 0 {
		response["interval"] = result.Interval
	}
	return results.HttpRespWriteJson(w, response, "")
}
