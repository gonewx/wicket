// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// maxRequestUriLength is the length above which the wrapped validator refuses
// a request_uri before anything is fetched.
const maxRequestUriLength = 512

// AuthorizeRequestUriErrorValidator decorates an authorize request validator
// so that every request_uri the server would have to fetch gets the same
// answer when it yields no acceptable request object: invalid_request_uri
// without a description. Anybody who knows a client_id can name an address
// here, and different answers would tell what the server found at it.
//
// RFC 9101 sections 6.1 and 6.2 ask for invalid_request_object when a request
// object that was fetched cannot be decrypted or its signature is not valid.
// The decorator departs from that on purpose. Request objects passed by value
// and pushed authorization requests keep their answers, and so does a
// request_uri that is too long, which is refused before a fetch.
//
// Only the error and its description are replaced. A request object that passed
// every check of the wrapped validator before another decorator refused it was
// signed by the client, and the error page may then still show the redirect URI
// and the display settings of the request. That tells nothing about an address:
// whoever can have such an object fetched can have a valid one fetched.
//
// It has to be the outermost decorator: others refuse request objects too.
type AuthorizeRequestUriErrorValidator struct {
	inner validators.AuthorizeRequestValidator
}

// NewAuthorizeRequestUriErrorValidator wraps inner.
func NewAuthorizeRequestUriErrorValidator(inner validators.AuthorizeRequestValidator) *AuthorizeRequestUriErrorValidator {
	return &AuthorizeRequestUriErrorValidator{inner: inner}
}

// Inner returns the wrapped validator.
func (v *AuthorizeRequestUriErrorValidator) Inner() validators.AuthorizeRequestValidator {
	return v.inner
}

func (v *AuthorizeRequestUriErrorValidator) Validate(ctx context.Context, values url.Values, subject *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	// Read before the call: the wrapped validator replaces request_uri by the
	// request object it fetched.
	requestUri := strings.TrimSpace(values.Get(wicket.AuthorizeRequestRequestUri))
	result := v.inner.Validate(ctx, values, subject, phase)
	if requestUri == "" || len(requestUri) > maxRequestUriLength || strings.HasPrefix(requestUri, storage.PushedAuthorizationRequestURIPrefix) {
		return result
	}
	if result == nil || result.ValidationResult == nil ||
		!errors.Is(result.Error, wicket.AuthorizeErrorsInvalidRequestObject) && !errors.Is(result.Error, wicket.AuthorizeErrorsInvalidRequestUri) {
		return result
	}
	return validators_models.NewAuthorizeRequestValidationResultWithErr(result.ValidatedRequest, wicket.AuthorizeErrorsInvalidRequestUri, "")
}
