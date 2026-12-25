// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// parameterParser reads name:parameter scopes.
type parameterParser struct{}

func (parameterParser) ParseScopeValues(scopes []string) *validators_models.ParsedScopesResult {
	result := &validators_models.ParsedScopesResult{}
	for _, raw := range scopes {
		name, parameter, _ := strings.Cut(raw, ":")
		result.ParsedScopes = append(result.ParsedScopes, &validators_models.ParsedScopeValue{RawValue: raw, ParsedName: name, ParsedParameter: parameter})
	}
	return result
}

// selectionValidator serves the isolated orders and payments resources, which
// share a scope, and the common one, which is not isolated and also lists the
// name of an identity scope. alone belongs to no resource.
func selectionValidator(t *testing.T) *ResourceValidator {
	t.Helper()
	api := func(name string, isolated bool, scopes ...string) *storage_models.ApiResource {
		r := storage_models.NewApiResource()
		r.Name = name
		r.RequireResourceGap = isolated
		r.Scopes = scopes
		return r
	}
	var scopes []*storage_models.ApiScope
	for _, name := range []string{"orders", "payments", "shared", "common", "alone"} {
		scope := storage_models.NewApiScope()
		scope.Name = name
		scopes = append(scopes, scope)
	}
	store, err := memory.NewMemoryResourcesStore(
		[]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()},
		[]*storage_models.ApiResource{
			api(resourceOrders, true, "orders", "shared"),
			api(resourcePayments, true, "payments", "shared"),
			api(resourceCommon, false, "common", "openid"),
		},
		scopes,
	)
	require.NoError(t, err)
	return NewResourceValidator(store, parameterParser{}, slog.Default())
}

func selectedResult(t *testing.T, scope string, resources ...string) *validators_models.ResourceValidationResult {
	t.Helper()
	scopes := strings.Fields(scope)
	result, err := selectionValidator(t).ValidateRequestedResources(context.Background(), &validators_models.ResourceValidationRequest{
		Client:                         newResourceValidatorClient([]string{"openid", "orders", "payments", "shared", "common", "alone", "offline_access"}),
		Scopes:                         scopes,
		ResourceGaps:                   resources,
		IncludeNonIsolatedApiResources: strings.Contains(scope, "offline_access"),
	})
	require.NoError(t, err)
	require.True(t, result.Succeeded())
	return result
}

func TestScopesOfOtherResourcesAreNotSelected(t *testing.T) {
	t.Parallel()

	const all = "openid orders payments shared common alone"
	for name, tc := range map[string]struct {
		scope     string
		resources []string
		want      string
	}{
		"no resource":           {all, nil, all},
		"one resource":          {all, []string{resourceOrders}, "openid orders shared alone"},
		"two resources":         {all, []string{resourcePayments, resourceOrders}, "openid orders payments shared alone"},
		"with offline access":   {all + " offline_access", []string{resourceOrders}, "openid orders shared common alone offline_access"},
		"not isolated resource": {all, []string{resourceCommon}, "openid common alone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, strings.Fields(tc.want), selectedResult(t, tc.scope, tc.resources...).RawScopeValues())
		})
	}
}

func TestParameterizedScopesFollowTheirResource(t *testing.T) {
	t.Parallel()

	const scope = "openid orders:1 payments:2 shared:3 common:4 alone:5"
	named := selectedResult(t, scope, resourceOrders)
	require.Equal(t, []string{"openid", "orders:1", "shared:3", "alone:5"}, named.RawScopeValues())
	require.Equal(t, []string{"orders:1", "shared:3"}, named.FilterByResourceGap(resourceOrders).RawScopeValues())
	require.Equal(t, []string{"openid", "alone:5"}, named.FilterByResourceGap("").RawScopeValues())
	require.Equal(t, []string{"openid", "common:4", "alone:5"}, selectedResult(t, scope).FilterByResourceGap("").RawScopeValues())
}
