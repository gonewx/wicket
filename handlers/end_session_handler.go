// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// EndSessionHandler serves RP-initiated logout requests.
type EndSessionHandler struct {
	requestValidator validators.EndSessionRequestValidator
	session          services.UserSession
	options          *config_options.WicketOptions
	logger           *slog.Logger
}

func NewEndSessionHandler(
	requestValidator validators.EndSessionRequestValidator,
	session services.UserSession,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *EndSessionHandler {
	return &EndSessionHandler{
		requestValidator: requestValidator,
		session:          session,
		options:          options,
		logger:           logger,
	}
}

func (h *EndSessionHandler) Process(w http.ResponseWriter, r *http.Request) error {
	var parameters url.Values
	switch r.Method {
	case http.MethodGet:
		parameters = r.URL.Query()
	case http.MethodPost:
		if !extensions.HasApplicationFormContentType(r) {
			return results.NewStatusCodeResult(http.StatusUnsupportedMediaType).Execute(w, r)
		}
		if err := r.ParseForm(); err != nil {
			return results.NewStatusCodeResult(http.StatusBadRequest).Execute(w, r)
		}
		parameters = r.PostForm
	default:
		return results.NewMethodNotAllowedResult(http.MethodGet, http.MethodPost).Execute(w, r)
	}
	if !h.options.Endpoints.EnableEndSessionEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}

	user := h.session.GetUser()
	// Read before the validation: the parameters are handed over to it.
	hint := parameters.Get(wicket.EndSessionRequestIdTokenHint)
	clientIds := slices.Clone(parameters["client_id"])
	validationResult, err := h.requestValidator.Validate(r.Context(), parameters, user)
	if errors.Is(err, validators.ErrUnavailable) {
		// The token validator of the host could not judge the hint. That must
		// not keep the user from signing out, so the hint counts as invalid.
		validationResult, err = validators_models.NewEndSessionValidationResult(), nil
		validationResult.Error = errors.New("id_token_hint cannot be validated")
	}
	if err != nil {
		return fmt.Errorf("validate end-session request: %w", err)
	}
	if hint != "" && validationResult != nil && validationResult.Error == nil && validationResult.ValidatedRequest != nil {
		validationResult = h.checkClientId(clientIds, validationResult)
	}

	// Both the valid and the invalid request land on the logout page; an
	// invalid request simply carries no logout message (result behavior).
	return results.NewSubjectEndSessionResult(validationResult, h.logoutTarget(user, hint)).Execute(w, r)
}

// checkClientId returns result if every client_id of the request that has a
// value names the client the id_token_hint was issued to, and an invalid
// result otherwise (OpenID Connect RP-Initiated Logout 1.0 section 2). The
// user is then asked and not sent back to a client.
func (h *EndSessionHandler) checkClientId(clientIds []string, result *validators_models.EndSessionValidationResult) *validators_models.EndSessionValidationResult {
	issuedTo := ""
	if request := result.ValidatedRequest.ValidatedRequest; request != nil && request.Client != nil {
		issuedTo = request.Client.ClientId
	}
	if !slices.ContainsFunc(clientIds, func(id string) bool { return id != "" && id != issuedTo }) {
		return result
	}
	// The values of the request are not logged: anyone can send any.
	if h.logger != nil {
		h.logger.Info("End session request refused: client_id is not the client the id_token_hint was issued to",
			slog.String("clientId", issuedTo))
	}
	invalid := validators_models.NewEndSessionValidationResult()
	invalid.Error = errors.New("client_id does not match id_token_hint")
	return invalid
}

// logoutTarget names whom a logout request that passed the validation is
// about: the signed-in user, or without one the subject of the id_token_hint,
// and the session the hint was issued in. The host's authentication cookie may
// be missing here and arrive with the logout page, as on a cross-site POST, so
// the comparison with the request is left to the logout context.
//
// The hint is not verified again: a request with a hint passes the validation
// only when this server issued the hint, and a result with an error writes no
// logout message.
func (h *EndSessionHandler) logoutTarget(user *claims.ClaimsPrincipal, hint string) results.LogoutTarget {
	var target results.LogoutTarget
	if user != nil && extensions.ClaimsPrincipalIsAuthenticated(user) {
		target.SubjectId = extensions.GetSubjectIdFromPrincipal(user)
	}
	if hint == "" {
		return target
	}

	// An empty session belongs to no request: the user is asked.
	unknown := ""
	token, err := jwt.ParseInsecure([]byte(hint))
	if err != nil {
		target.HintSessionId = &unknown
		return target
	}
	subject, _ := token.Subject()
	if target.SubjectId == "" {
		target.SubjectId = subject
	}
	if subject == "" || subject != target.SubjectId {
		target.HintSessionId = &unknown
		return target
	}
	var sessionId string
	switch {
	case token.Get(wicket.JwtClaimTypesSessionId, &sessionId) == nil:
		target.HintSessionId = &sessionId
	case token.Has(wicket.JwtClaimTypesSessionId), h.issuesSessionId():
		target.HintSessionId = &unknown
	}
	return target
}

// issuesSessionId reports whether identity tokens issued in a session carry
// its identifier under the current options.
func (h *EndSessionHandler) issuesSessionId() bool {
	return h.options.ServerSideSessions != nil && h.options.ServerSideSessions.Enabled && h.options.Endpoints.EnableCheckSessionEndpoint
}
