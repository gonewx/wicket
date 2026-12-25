// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/handlers/results"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// The value a host's own response generator sets reaches the client as is.
func TestCustomAuthorizeResponseGeneratorKeepsItsSessionState(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"host value", ""} {
		t.Run("value "+value, func(t *testing.T) {
			t.Parallel()
			validation := validators_models.NewAuthorizeRequestValidationResult(sessionBoundRequest())
			response := responses_models.NewAuthorizeResponse()
			response.Request = validation.ValidatedRequest
			response.SessionState = value
			base := newBaseHandler(validation, responses_models.NewInteractionResponse(), response, nil)

			result, err := base.dispatch(context.Background(), validation, nil)

			require.NoError(t, err)
			authorized, ok := result.(*results.AuthorizeResult)
			require.True(t, ok, "%T", result)
			require.Equal(t, value, authorized.Response.SessionState)
		})
	}
}
