// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	test_common "github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func bearerSchemeValidate(t *testing.T, authorization string) *validators_models.BearerTokenUsageValidationResult {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", authorization)

	result, err := NewBearerTokenUsageValidator(test_common.NewTestLogger()).Validate(req)
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

// RFC 9110 §11.1: the scheme name is case-insensitive; §11.4: one or more
// spaces (1*SP) separate it from the token.
func TestBearerTokenUsageValidatorSchemeFindsToken(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"Bearer tok", "bearer tok", "BEARER tok", "Bearer   tok"} {
		t.Run(authorization, func(t *testing.T) {
			t.Parallel()

			result := bearerSchemeValidate(t, authorization)
			require.True(t, result.TokenFound)
			require.Equal(t, "tok", result.Token)
			require.Equal(t, validators_models.AuthorizationHeader, result.UsageType)
		})
	}
}

// A scheme not followed by a space (another scheme name such as BearerX, or
// a tab separator) and a scheme without a token carry no bearer token.
func TestBearerTokenUsageValidatorSchemeFindsNoToken(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"BearerX", "Bearertok", "Bearer\ttok", "Bearer", "bearer   "} {
		t.Run(authorization, func(t *testing.T) {
			t.Parallel()

			result := bearerSchemeValidate(t, authorization)
			require.False(t, result.TokenFound)
			require.Empty(t, result.Token)
		})
	}
}
