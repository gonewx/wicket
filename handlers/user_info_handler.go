// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// UserInfoHandler serves the OpenID Connect userinfo endpoint over bearer
// authentication and, once SetDPoP was called, DPoP authentication.
type UserInfoHandler struct {
	bearerValidator  *validators_impl.BearerTokenUsageValidator
	requestValidator validators.UserInfoRequestValidator
	generator        responses.UserInfoResponseGenerator
	options          *config_options.WicketOptions
	logger           *slog.Logger
	certificates     ClientCertificateSource
	// dpop is set by SetDPoP; nil leaves the DPoP scheme unrecognized.
	dpop *userInfoDPoP
}

func NewUserInfoHandler(
	bearerValidator *validators_impl.BearerTokenUsageValidator,
	requestValidator validators.UserInfoRequestValidator,
	generator responses.UserInfoResponseGenerator,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *UserInfoHandler {
	return &UserInfoHandler{
		bearerValidator:  bearerValidator,
		requestValidator: requestValidator,
		generator:        generator,
		options:          options,
		logger:           logger,
	}
}

func (h *UserInfoHandler) Process(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return results.NewMethodNotAllowedResult(http.MethodGet, http.MethodPost).Execute(w, r)
	}
	if !h.options.Endpoints.EnableUserInfoEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}

	if h.dpop != nil {
		if token, found, malformed := dpop.AuthorizationToken(r); found {
			return h.processDPoP(w, r, token, malformed)
		}
	}

	usage, err := h.bearerValidator.Validate(r)
	if err != nil {
		return results.NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidRequest, "").Execute(w, r)
	}
	if usage == nil || !usage.TokenFound {
		if h.dpop != nil {
			// Either scheme may present the token (RFC 9449 section 7.1).
			return results.NewBearerAndDPoPChallengeResult(wicket.ProtectedResourceErrorsInvalidToken, "", h.dpop.algorithms).Execute(w, r)
		}
		return results.NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidToken, "").Execute(w, r)
	}

	validationResult, err := h.requestValidator.ValidateRequest(r.Context(), usage.Token)
	if err != nil {
		return fmt.Errorf("validate userinfo request: %w", err)
	}
	if validationResult.Error != nil {
		return results.NewProtectedResourceErrorResult(validationResult.Error, validationResult.Description).Execute(w, r)
	}
	if validationResult.TokenValidationResult != nil {
		if written, err := h.rejectBoundBearer(w, r, validationResult.TokenValidationResult.Claims); written {
			return err
		}
		if err := h.checkCertificateBinding(r, validationResult.TokenValidationResult.Claims); err != nil {
			return results.NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidToken, "").Execute(w, r)
		}
	}

	return h.respond(w, r, validationResult)
}

// respond writes the claims of an accepted token. Their sub has to be a single
// string, the subject of the token (OpenID Connect Core 1.0 sections 2 and
// 5.3.2): a client that takes any other value would confuse two users.
func (h *UserInfoHandler) respond(w http.ResponseWriter, r *http.Request, validationResult *validators_models.UserInfoRequestValidationResult) error {
	entries, err := h.generator.Handle(r.Context(), validationResult)
	if err != nil {
		return fmt.Errorf("generate userinfo response: %w", err)
	}
	expected := ""
	if validationResult.Subject != nil {
		expected = extensions.GetSubjectIdFromPrincipal(validationResult.Subject)
	}
	subject, single := entries[wicket.JwtClaimTypesSubject].(string)
	if !single || (expected != "" && subject != expected) {
		return errors.New("generate userinfo response: the sub claims do not name exactly the subject of the token")
	}
	return results.NewUserInfoResult(entries).Execute(w, r)
}
