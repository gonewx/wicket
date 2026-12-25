// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/handlers/results"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// invalid_target travels to the client only when the request was validated
// and its response could not be issued: before that the redirect URI may not
// have been checked.
func TestInvalidTargetReachesTheClientOnlyAfterValidation(t *testing.T) {
	t.Parallel()

	valid := validators_models.NewAuthorizeRequestValidationResult(validRequest())
	invalid := validators_models.NewAuthorizeRequestValidationResultWithErr(validRequest(), wicket.AuthorizeErrorsInvalidTarget, "refused")
	proceed := responses_models.NewInteractionResponse()
	for name, tc := range map[string]struct {
		validation  *validators_models.AuthorizeRequestValidationResult
		interaction *responses_models.InteractionResponse
		generator   error
		wantClient  bool
	}{
		"validation":     {invalid, proceed, nil, false},
		"interaction":    {valid, &responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsInvalidTarget}, nil, false},
		"response":       {valid, proceed, wicket.AuthorizeErrorsInvalidTarget, true},
		"other response": {valid, proceed, fmt.Errorf("signing failed"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := newBaseHandler(tc.validation, tc.interaction, nil, tc.generator)
			result, err := base.dispatch(context.Background(), tc.validation, nil)
			require.NoError(t, err)
			_, client := result.(*results.AuthorizeClientErrorResult)
			require.Equal(t, tc.wantClient, client, "%T", result)
		})
	}
}
