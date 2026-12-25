// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"testing"

	"github.com/stretchr/testify/require"

	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// mixedResult is the result of a request for an isolated and an open API
// resource. api:1 and alone:1 carry a parameter; alone and alone.read belong
// to no API resource.
func mixedResult(offline bool) *ResourceValidationResult {
	api := func(name string, isolated bool, scopes ...string) *storage_models.ApiResource {
		r := storage_models.NewApiResource()
		r.Name = name
		r.RequireResourceGap = isolated
		r.Scopes = scopes
		return r
	}
	result := &ResourceValidationResult{
		Resources: storage_models.NewResources(
			storage_models.WithResourcesOfflineAccess(offline),
			storage_models.WithResourcesIdentityResources([]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()}),
			storage_models.WithResourcesApiResources([]*storage_models.ApiResource{api("isolated", true, "secret", "api"), api("open", false, "open")}),
		),
		ParsedScopes: []*ParsedScopeValue{
			{RawValue: "openid", ParsedName: "openid"},
			{RawValue: "api:1", ParsedName: "api", ParsedParameter: "1"},
			{RawValue: "alone:1", ParsedName: "alone", ParsedParameter: "1"},
			{RawValue: "secret", ParsedName: "secret"},
			{RawValue: "alone.read", ParsedName: "alone.read"},
			{RawValue: "open", ParsedName: "open"},
		},
	}
	if offline {
		result.ParsedScopes = append(result.ParsedScopes, &ParsedScopeValue{RawValue: "offline_access", ParsedName: "offline_access"})
	}
	return result
}

func TestFilterWithoutResourceKeepsScopesOfNoResource(t *testing.T) {
	t.Parallel()

	require.Equal(t, []string{"openid", "alone:1", "alone.read", "open"}, mixedResult(false).FilterByResourceGap("").RawScopeValues())
	require.Equal(t, []string{"openid", "alone:1", "alone.read", "open", "offline_access"}, mixedResult(true).FilterByResourceGap("").RawScopeValues())
}

// The isolated resource lists openid as well and is left out; openid stays.
func TestFilterWithoutResourceKeepsIdentityScopeOfIsolatedResource(t *testing.T) {
	t.Parallel()

	result := mixedResult(false)
	isolated := utils.FirstOrDefaultPred(result.Resources.ApiResources(), func(x *storage_models.ApiResource) bool { return x.Name == "isolated" })
	isolated.Scopes = append(isolated.Scopes, "openid")
	filtered := result.FilterByResourceGap("")
	require.Equal(t, []string{"openid", "alone:1", "alone.read", "open"}, filtered.RawScopeValues())
	require.Len(t, filtered.Resources.IdentityResources(), 1)
	require.NotContains(t, filtered.Resources.ApiResources(), isolated)
}

func TestFilterByResourceDropsScopesOfNoResource(t *testing.T) {
	t.Parallel()

	require.Equal(t, []string{"api:1", "secret", "offline_access"}, mixedResult(true).FilterByResourceGap("isolated").RawScopeValues())
}
