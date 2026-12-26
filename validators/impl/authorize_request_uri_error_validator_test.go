// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// objectMergingValidator stands in for the wrapped validator: like the real
// one it replaces request_uri by the request object it fetched, and then
// answers with err.
type objectMergingValidator struct{ err error }

func (v objectMergingValidator) Validate(_ context.Context, values url.Values, _ *claims.ClaimsPrincipal, _ validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	request := validators_models.NewValidatedAuthorizeRequest()
	request.Raw = values
	if values.Get(wicket.AuthorizeRequestRequestUri) != "" {
		values.Del(wicket.AuthorizeRequestRequestUri)
		values.Set(wicket.AuthorizeRequestRequest, "header.payload.signature")
	}
	return validators_models.NewAuthorizeRequestValidationResultWithErr(request, v.err, "inner")
}

func TestAuthorizeRequestUriErrorValidator(t *testing.T) {
	t.Parallel()

	const reference = "https://rp.example/request.jwt"
	object, uri := error(wicket.AuthorizeErrorsInvalidRequestObject), error(wicket.AuthorizeErrorsInvalidRequestUri)
	for name, tc := range map[string]struct {
		requestUri      string
		err             error
		wantErr         error
		wantDescription string
	}{
		"object that is not valid":       {reference, object, uri, ""},
		"nothing fetched":                {reference, uri, uri, ""},
		"white space around the address": {" " + reference + "\t", object, uri, ""},
		"longest address":                {reference + "?" + strings.Repeat("a", 512-len(reference)-1), object, uri, ""},
		"address that is too long":       {reference + "?" + strings.Repeat("a", 512-len(reference)), uri, uri, "inner"},
		"pushed handle":                  {storage.PushedAuthorizationRequestURIPrefix + "handle", object, object, "inner"},
		"unknown pushed handle":          {storage.PushedAuthorizationRequestURIPrefix + "handle", uri, uri, "inner"},
		"object by value":                {"", object, object, "inner"},
		"blank address":                  {" ", object, object, "inner"},
		"other error":                    {reference, wicket.AuthorizeErrorsInvalidRequest, wicket.AuthorizeErrorsInvalidRequest, "inner"},
		"switched off":                   {reference, wicket.AuthorizeErrorsRequestUriNotSupported, wicket.AuthorizeErrorsRequestUriNotSupported, "inner"},
		"accepted":                       {reference, nil, nil, "inner"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inner := objectMergingValidator{err: tc.err}
			validator := NewAuthorizeRequestUriErrorValidator(inner)
			if validator.Inner() != inner {
				t.Fatalf("Inner() = %v", validator.Inner())
			}
			result := validator.Validate(context.Background(), url.Values{wicket.AuthorizeRequestRequestUri: {tc.requestUri}}, nil, validators.AuthorizeRequestPhaseEntry)
			if !errors.Is(result.Error, tc.wantErr) || result.Description != tc.wantDescription || result.ValidatedRequest == nil {
				t.Fatalf("result = %v %q, want %v %q", result.Error, result.Description, tc.wantErr, tc.wantDescription)
			}
		})
	}
}
