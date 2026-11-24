// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestAuthorizeProtocolValidationPkce(t *testing.T) {
	lengths := config_options.NewInputLengthRestrictions()

	tests := []struct {
		desc       string
		clientIds  []string
		parameters func(clientid string) url.Values
		expected   func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult)
	}{
		{
			desc:      "valid_openid_code_request_with_challenge_and_plain_method_should_be_forbidden_if_plain_is_forbidden",
			clientIds: []string{"codeclient.pkce", "codeclient"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength))
				values.Add(wicket.AuthorizeRequestCodeChallengeMethod, wicket.CodeChallengeMethodsPlain)
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("Transform algorithm not supported", result.Description)
			},
		},
		{
			desc:      "valid_openid_code_request_with_challenge_and_sh256_method_should_be_allowed",
			clientIds: []string{"codeclient.pkce", "codeclient"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength))
				values.Add(wicket.AuthorizeRequestCodeChallengeMethod, wicket.CodeChallengeMethodsSha256)
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.NoError(result.Error)
				r.Equal(strings.Repeat("x", lengths.CodeChallengeMinLength), result.ValidatedRequest.CodeChallenge)
			},
		},
		{
			desc:      "valid_openid_code_request_with_challenge_and_missing_method_should_be_allowed_if_plain_is_allowed",
			clientIds: []string{"codeclient.pkce.plain", "codeclient.plain"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength))
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.NoError(result.Error)
				r.Equal(strings.Repeat("x", lengths.CodeChallengeMinLength), result.ValidatedRequest.CodeChallenge)
				r.Equal(wicket.CodeChallengeMethodsPlain, result.ValidatedRequest.CodeChallengeMethod)
			},
		},
		{
			desc:      "valid_openid_code_request_with_challenge_and_missing_method_should_be_forbidden_if_plain_is_forbidden",
			clientIds: []string{"codeclient.pkce", "codeclient"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength))
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("Transform algorithm not supported", result.Description)
			},
		},
		{
			desc:      "openid_code_request_missing_challenge_should_be_rejected",
			clientIds: []string{"codeclient.pkce"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("code challenge required", result.Description)
			},
		},
		{
			desc:      "openid_hybrid_request_missing_challenge_should_be_rejected",
			clientIds: []string{"hybridclient.pkce"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCodeIdToken)
				values.Add(wicket.AuthorizeRequestNonce, "nonce")

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("code challenge required", result.Description)
			},
		},
		{
			desc:      "openid_code_request_with_challenge_and_invalid_method_should_be_rejected",
			clientIds: []string{"codeclient.pkce", "codeclient.pkce.plain", "codeclient", "codeclient.plain"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength))
				values.Add(wicket.AuthorizeRequestCodeChallengeMethod, "invalid")
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("Transform algorithm not supported", result.Description)
			},
		},
		{
			desc:      "openid_code_request_with_too_short_challenge_should_be_rejected",
			clientIds: []string{"codeclient.pkce", "codeclient.pkce.plain", "codeclient", "codeclient.plain"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMinLength-1))
				values.Add(wicket.AuthorizeRequestCodeChallengeMethod, wicket.CodeChallengeMethodsPlain)
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("Invalid code_challenge", result.Description)
			},
		},
		{
			desc:      "openid_code_request_with_too_long_challenge_should_be_rejected",
			clientIds: []string{"codeclient.pkce", "codeclient.pkce.plain", "codeclient", "codeclient.plain"},
			parameters: func(clientid string) url.Values {
				values := url.Values{}
				values.Add(wicket.AuthorizeRequestClientId, clientid)
				values.Add(wicket.AuthorizeRequestScope, "openid")
				values.Add(wicket.AuthorizeRequestCodeChallenge, strings.Repeat("x", lengths.CodeChallengeMaxLength+1))
				values.Add(wicket.AuthorizeRequestCodeChallengeMethod, wicket.CodeChallengeMethodsPlain)
				values.Add(wicket.AuthorizeRequestRedirectUri, "https://server/cb")
				values.Add(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)

				return values
			},
			expected: func(r *require.Assertions, result *validators_models.AuthorizeRequestValidationResult) {
				r.Error(result.Error)
				r.ErrorIs(result.Error, wicket.AuthorizeErrorsInvalidRequest)
				r.Equal("Invalid code_challenge", result.Description)
			},
		},
	}

	for _, tc := range tests {
		for _, clientId := range tc.clientIds {
			t.Run(tc.desc+clientId, func(t *testing.T) {
				r := require.New(t)
				validator, err := createAuthorizeRequestValidator()
				r.NoError(err)

				resp := validator.Validate(context.Background(), tc.parameters(clientId), nil, validators.AuthorizeRequestPhaseEntry)
				tc.expected(r, resp)
			})
		}
	}
}
