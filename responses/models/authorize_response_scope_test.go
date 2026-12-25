// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"testing"

	"github.com/stretchr/testify/require"

	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestScopeIsThatOfTheAccessTokenOnlyWhenThereIsOne(t *testing.T) {
	t.Parallel()

	scope := storage_models.NewApiScope()
	scope.Name = "granted"
	response := NewAuthorizeResponse()
	response.Request = &validators_models.ValidatedAuthorizeRequest{ValidatedRequest: &validators_models.ValidatedRequest{
		ValidatedResources: validators_models.NewResourceValidationResultWithResources(storage_models.NewResources(
			storage_models.WithResourcesApiScopes([]*storage_models.ApiScope{scope}))),
	}}
	response.AccessTokenScopes = []string{"token"}
	require.Equal(t, "granted", response.Scope())
	response.AccessToken = "value"
	require.Equal(t, "token", response.Scope())
}
