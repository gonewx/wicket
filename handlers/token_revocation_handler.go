// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/refreshstore"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// basicChallenge is the challenge written when the client authenticated with
// the Basic scheme or with an Authorization header whose scheme cannot be
// read. RFC 7617 §2 makes the realm parameter mandatory for Basic.
const basicChallenge = `Basic realm="wicket"`

// dottedRefreshTokenLookupFailureMessage is the fixed text of the error the
// lookup of a dotted handle in the refresh token store reports when the store
// fails. A handle is a credential and a store may echo the key it was given,
// or its connection details, in its own error, so the text does not vary with
// what the store returned.
const dottedRefreshTokenLookupFailureMessage = "look up refresh token: refresh token store read failed"

// TokenRevocationHandler serves RFC 7009 token revocation for authenticated
// clients. It revokes refresh tokens and reference access tokens; a JWT
// access token carries no server-side state and is refused.
type TokenRevocationHandler struct {
	clientValidator   validators.ClientSecretValidator
	requestValidator  validators.TokenRevocationRequestValidator
	generator         responses.TokenRevocationResponseGenerator
	refreshTokenStore storage.RefreshTokenStore
	options           *config_options.WicketOptions
	logger            *slog.Logger
}

// NewTokenRevocationHandler builds the revocation handler. refreshTokenStore
// lets a refresh token handle containing a "." be revoked (see Process); a
// nil store refuses every token containing a "." as a JWT.
func NewTokenRevocationHandler(
	clientValidator validators.ClientSecretValidator,
	requestValidator validators.TokenRevocationRequestValidator,
	generator responses.TokenRevocationResponseGenerator,
	refreshTokenStore storage.RefreshTokenStore,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *TokenRevocationHandler {
	return &TokenRevocationHandler{
		clientValidator:   clientValidator,
		requestValidator:  requestValidator,
		generator:         generator,
		refreshTokenStore: refreshTokenStore,
		options:           options,
		logger:            logger,
	}
}

func (h *TokenRevocationHandler) Process(w http.ResponseWriter, r *http.Request) error {
	// A switched-off endpoint answers as if it did not exist, whatever the
	// request looks like, and before anything of the request is read.
	if !h.options.Endpoints.EnableTokenRevocationEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}
	if r.Method != http.MethodPost {
		return results.NewMethodNotAllowedResult(http.MethodPost).Execute(w, r)
	}
	if !extensions.HasApplicationFormContentType(r) {
		return results.NewStatusCodeResult(http.StatusUnsupportedMediaType).Execute(w, r)
	}
	if err := r.ParseForm(); err != nil {
		return results.NewTokenRevocationErrorResult(wicket.TokenErrorsInvalidRequest).Execute(w, r)
	}
	// A revocation request has the parameters of an introspection request.
	if repeatedParameter(r.PostForm, introspectionParameters) != "" {
		return results.NewTokenRevocationErrorResult(wicket.TokenErrorsInvalidRequest).Execute(w, r)
	}

	clientResult := h.clientValidator.Validate(r)
	if clientResult != nil && errors.Is(clientResult.Error, clientassertion.ErrAuthenticationUnavailable) {
		writeClientAuthenticationUnavailable(w)
		return nil
	}
	if clientResult == nil || clientResult.Error != nil || clientResult.Client == nil {
		h.debug("revocation client authentication failed")
		challenge := authorizationChallenge(r)
		return results.NewClientAuthenticationErrorResult(challenge).Execute(w, r)
	}

	// RFC 7009 §2.1 carries the parameters in the request body; the query
	// string is never consulted.
	if len(r.PostForm) == 0 {
		return results.NewTokenRevocationErrorResult(wicket.TokenErrorsInvalidRequest).Execute(w, r)
	}

	validation, err := h.requestValidator.ValidateRequest(r.Context(), r.PostForm, clientResult.Client)
	if err != nil {
		return fmt.Errorf("validate revocation request: %w", err)
	}
	if validation.Error != nil {
		return results.NewTokenRevocationErrorResult(validation.Error).Execute(w, r)
	}

	// A JWT access token cannot be revoked here, so it is refused rather than
	// answered with a 200 that would promise it is no longer usable (RFC 7009
	// §2.2.1). The test for the JWT form is the same one access token
	// validation uses to tell a JWT from a reference handle; see
	// ValidateAccessToken in validators/impl/token_validator.go. It looks at
	// the form only: the token is not parsed.
	//
	// A refresh token handle may contain a "." too (a host-written or
	// migrated one is redeemable at the token endpoint), so with the
	// refresh_token hint or no hint the refresh token store is asked first.
	// Only the requesting client's own refresh token is revoked; anything
	// else (a miss, another client's token, the access_token hint, a
	// reference handle containing a ".") gets the same refusal, so the answer
	// does not tell whether another client's handle exists.
	if strings.Contains(validation.Token, ".") {
		revoked, err := h.revokeDottedRefreshToken(r, validation, clientResult.Client.ClientId)
		if err != nil {
			return err
		}
		if revoked {
			results.HttpRespSetNoCache(w)
			w.WriteHeader(http.StatusOK)
			return nil
		}
		h.debug("revocation request rejected",
			slog.String("clientId", clientResult.Client.ClientId),
			slog.String("tokenTypeHint", validation.TokenTypeHint),
			slog.String("error", wicket.RevocationErrorsUnsupportedTokenType.Error()),
		)
		return results.NewTokenRevocationErrorResult(wicket.RevocationErrorsUnsupportedTokenType).Execute(w, r)
	}

	response, err := h.generator.Handle(r.Context(), validation)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}

	// RFC 7009 §2.2: the answer is 200 whether or not the token was found,
	// so the generator's result only feeds the log.
	h.debug("revocation request processed",
		slog.String("clientId", clientResult.Client.ClientId),
		slog.String("tokenTypeHint", validation.TokenTypeHint),
		slog.Bool("found", response != nil && response.Success),
	)

	results.HttpRespSetNoCache(w)
	w.WriteHeader(http.StatusOK)
	return nil
}

// revokeDottedRefreshToken revokes a token containing a "." when it is a
// refresh token of the requesting client and the hint allows a refresh
// token. It reports false, leaving every store untouched, when the token
// must be refused instead.
func (h *TokenRevocationHandler) revokeDottedRefreshToken(
	r *http.Request,
	validation *validators_models.TokenRevocationRequestValidationResult,
	clientId string,
) (bool, error) {
	if h.refreshTokenStore == nil {
		return false, nil
	}
	if validation.TokenTypeHint != "" && validation.TokenTypeHint != wicket.TokenTypeHintsRefreshToken {
		return false, nil
	}

	token, err := h.refreshTokenStore.GetRefreshToken(r.Context(), validation.Token)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return false, nil
		}
		return false, refreshstore.Failure(r.Context(), h.logger, storeerr.Fixed(dottedRefreshTokenLookupFailureMessage, err), "revoke_lookup", clientId)
	}
	if token == nil || token.ClientId != clientId {
		return false, nil
	}

	// The generator does the revocation, so the ownership check and the
	// cascade to the pair's reference tokens are the usual ones. The hint is
	// forced to refresh_token: without a hint the generator would search the
	// reference token store first and could stop at a reference token stored
	// under the same handle. This does not fully keep the dotted handle out
	// of the reference token store: if the refresh token is removed
	// concurrently between the lookup above and the generator's own lookup,
	// the generator's refresh_token-hint fallback searches the reference
	// token store and may revoke a same-client reference token stored under
	// the same handle, and the answer is 200 whatever the generator reports.
	forced := *validation
	forced.TokenTypeHint = wicket.TokenTypeHintsRefreshToken
	response, err := h.generator.Handle(r.Context(), &forced)
	if err != nil {
		return false, fmt.Errorf("revoke token: %w", err)
	}

	h.debug("revocation request processed",
		slog.String("clientId", clientId),
		slog.String("tokenTypeHint", validation.TokenTypeHint),
		slog.Bool("found", response != nil && response.Success),
	)
	return true, nil
}

func (h *TokenRevocationHandler) debug(msg string, args ...any) {
	if h.logger != nil {
		h.logger.Debug(msg, args...)
	}
}

// authorizationChallenge returns the WWW-Authenticate challenge answering the
// request's Authorization header: the header's scheme name, or the Basic
// challenge for Basic and for a scheme that cannot be read. It returns "" when
// the request carries no Authorization header.
func authorizationChallenge(r *http.Request) string {
	values, present := r.Header["Authorization"]
	if !present {
		return ""
	}

	scheme := ""
	if len(values) > 0 {
		if fields := strings.Fields(values[0]); len(fields) > 0 {
			scheme = fields[0]
		}
	}
	if scheme == "" || !isHttpToken(scheme) || strings.EqualFold(scheme, "Basic") {
		return basicChallenge
	}
	return scheme
}

// isHttpToken reports whether s is an RFC 9110 §5.6.2 token, the form an
// authentication scheme name takes.
func isHttpToken(s string) bool {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", c):
		default:
			return false
		}
	}
	return s != ""
}
