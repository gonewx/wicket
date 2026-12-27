// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"net/url"
	"strings"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// authorizeParameters are the parameters an authorization request may carry
// once at most (RFC 6749 section 3.1). resource may be repeated (RFC 8707
// section 2).
var authorizeParameters = []string{
	wicket.AuthorizeRequestClientId,
	wicket.AuthorizeRequestRedirectUri,
	wicket.AuthorizeRequestResponseType,
	wicket.AuthorizeRequestResponseMode,
	wicket.AuthorizeRequestScope,
	wicket.AuthorizeRequestState,
	wicket.AuthorizeRequestNonce,
	wicket.AuthorizeRequestPrompt,
	wicket.AuthorizeRequestMaxAge,
	wicket.AuthorizeRequestDisplay,
	wicket.AuthorizeRequestUiLocales,
	wicket.AuthorizeRequestIdTokenHint,
	wicket.AuthorizeRequestLoginHint,
	wicket.AuthorizeRequestAcrValues,
	wicket.AuthorizeRequestCodeChallenge,
	wicket.AuthorizeRequestCodeChallengeMethod,
	wicket.AuthorizeRequestRequest,
	wicket.AuthorizeRequestRequestUri,
	wicket.AuthorizeRequestDPoPJkt,
}

// tokenParameters are the parameters a token request may carry once at most
// (RFC 6749 section 3.2). The request validator answers a repeated resource
// with invalid_target.
var tokenParameters = []string{
	"client_id",
	"client_secret",
	"client_assertion",
	"client_assertion_type",
	wicket.TokenRequestGrantType,
	wicket.TokenRequestScope,
	wicket.TokenRequestCode,
	wicket.TokenRequestRedirectUri,
	wicket.TokenRequestCodeVerifier,
	wicket.TokenRequestRefreshToken,
	wicket.TokenRequestUserName,
	wicket.TokenRequestPassword,
	wicket.TokenRequestDeviceCode,
	wicket.TokenRequestAuthenticationRequestId,
}

// requiredTokenParameters are the parameters of a grant type whose absence is
// answered with invalid_request (RFC 6749 section 5.2) before the grant is
// looked at, so that an authorization code is not spent.
var requiredTokenParameters = map[string][]string{
	wicket.GrantTypeAuthorizationCode: {wicket.TokenRequestCode, wicket.TokenRequestRedirectUri},
	wicket.GrantTypePassword:          {wicket.TokenRequestUserName, wicket.TokenRequestPassword},
}

// refuseRepeatedParameters runs validate on the parameters of an authorization
// request and fails a valid request that repeats one. A parameter next to a
// request object, or to the reference of one, counts only when the object
// does not give it: the object prevails, however often the parameter comes.
func refuseRepeatedParameters(values url.Values, validate func() *validators_models.AuthorizeRequestValidationResult) *validators_models.AuthorizeRequestValidationResult {
	names := authorizeParameters
	withObject := values.Has(wicket.AuthorizeRequestRequest) || values.Has(wicket.AuthorizeRequestRequestUri)
	if withObject {
		names = []string{wicket.AuthorizeRequestClientId, wicket.AuthorizeRequestRequest, wicket.AuthorizeRequestRequestUri}
	}
	// The validator may write to values.
	repeated := repeatedParameter(values, names)
	validation := validate()
	if validation == nil || validation.Error != nil {
		return validation
	}
	if repeated == "" && withObject && validation.ValidatedRequest != nil && validation.ValidatedRequest.ValidatedRequest != nil {
		repeated = repeatedParameter(validation.ValidatedRequest.Raw, authorizeParameters)
	}
	if repeated == "" {
		return validation
	}
	return validators_models.NewAuthorizeRequestValidationResultWithErr(validation.ValidatedRequest, wicket.AuthorizeErrorsInvalidRequest, repeated)
}

// repeatedParameter returns the description of the error for the first of
// names that values holds more than once, or "".
func repeatedParameter(values url.Values, names []string) string {
	for _, name := range names {
		if len(values[name]) > 1 {
			return name + " must not be repeated"
		}
	}
	return ""
}

// refreshNeedsResource reports whether the scope parameter of a valid refresh
// request names only scopes that belong to API resources a token reaches only
// when the request names them, which it does not. The token would have no
// scope at all.
func refreshNeedsResource(request *validators_models.ValidatedTokenRequest) bool {
	return request != nil && request.GrantType == wicket.GrantTypeRefreshToken &&
		request.RequestedResourceGap == "" &&
		request.ValidatedRequest != nil && strings.TrimSpace(request.Raw.Get(wicket.TokenRequestScope)) != "" &&
		request.ValidatedResources != nil && len(request.ValidatedResources.RawScopeValues()) == 0
}

// missingTokenParameter returns the description of the error for the first
// required parameter values lacks, or "". A parameter without a value counts
// as omitted (RFC 6749 section 3.2).
func missingTokenParameter(values url.Values) string {
	grantType := values.Get(wicket.TokenRequestGrantType)
	if grantType == "" {
		return wicket.TokenRequestGrantType + " is missing"
	}
	for _, name := range requiredTokenParameters[grantType] {
		if values.Get(name) == "" {
			return name + " is missing"
		}
	}
	return ""
}
