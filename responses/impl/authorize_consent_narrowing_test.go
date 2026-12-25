// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models/messages"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/common"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// consentedRequest is a request that names requested, for the resources of
// scopes, each of which has the scope it maps to. offline also requests
// offline_access.
func consentedRequest(t *testing.T, requested []string, scopes map[string]string, offline bool) *validators_models.ValidatedAuthorizeRequest {
	t.Helper()
	var apis []*storage_models.ApiResource
	var apiScopes []*storage_models.ApiScope
	for name, scopeName := range scopes {
		api := storage_models.NewApiResource()
		api.Name = name
		api.Scopes = []string{scopeName}
		apis = append(apis, api)
		scope := storage_models.NewApiScope()
		scope.Name = scopeName
		apiScopes = append(apiScopes, scope)
	}
	req := consentRequest(t)
	req.ValidatedResources = validators_models.NewResourceValidationResultWithResources(storage_models.NewResources(
		storage_models.WithResourcesOfflineAccess(offline),
		storage_models.WithResourcesApiResources(apis),
		storage_models.WithResourcesApiScopes(apiScopes),
	))
	req.Raw = url.Values{wicket.AuthorizeRequestResource: requested}
	req.RequestedResourceIndiators = requested
	return req
}

func grantScopes(t *testing.T, req *validators_models.ValidatedAuthorizeRequest, scopes ...string) *common.MockConsentService {
	t.Helper()
	service := common.NewMockConsentService()
	service.RequiresConsentResult = true
	req.Client.AllowRememberConsent = true
	response := consentGenerator(service).HandleConsent(context.Background(), req, &messages.ConsentResponse{ScopesValuesConsented: scopes, RememberConsent: true})
	require.False(t, response.IsError(), "%v", response.Error)
	return service
}

func TestConsentNarrowsRequestedResources(t *testing.T) {
	t.Parallel()

	scopes := map[string]string{"https://api/a": "a", "https://api/A": "upper", "https://api/b": "b", "https://api/c": "c"}
	for name, tc := range map[string]struct {
		requested, consented, want []string
	}{
		"order is kept":         {[]string{"https://api/c", "https://api/a", "https://api/b"}, []string{"b", "c"}, []string{"https://api/c", "https://api/b"}},
		"repeated values":       {[]string{"https://api/b", "https://api/a", "https://api/b", "https://api/a"}, []string{"b"}, []string{"https://api/b", "https://api/b"}},
		"names are exact":       {[]string{"https://api/A", "https://api/a"}, []string{"a"}, []string{"https://api/a"}},
		"everything is granted": {[]string{"https://api/b", "https://api/a"}, []string{"a", "b", "c", "upper"}, []string{"https://api/b", "https://api/a"}},
		"no resource requested": {nil, []string{"a"}, nil},
		"nothing is left":       {[]string{"https://api/a"}, []string{"c"}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := slices.Clone(tc.requested)
			req := consentedRequest(t, tc.requested, scopes, false)
			grantScopes(t, req, tc.consented...)
			require.ElementsMatch(t, tc.want, req.RequestedResourceIndiators)
			require.True(t, slices.Equal(tc.want, req.RequestedResourceIndiators), "order: %v", req.RequestedResourceIndiators)
			require.Equal(t, raw, req.Raw[wicket.AuthorizeRequestResource], "the request parameters changed")
		})
	}
}

func TestConsentGrantsOfflineAccessOnlyWhenRequested(t *testing.T) {
	t.Parallel()

	for name, requested := range map[string]bool{"requested": true, "not requested": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			req := consentedRequest(t, nil, map[string]string{"https://api/a": "a"}, requested)
			consented := []string{"offline_access", "a"}
			service := grantScopes(t, req, consented...)
			require.Equal(t, requested, req.ValidatedResources.Resources.OfflineAccess)
			require.Equal(t, requested, slices.Contains(req.ValidatedResources.RawScopeValues(), "offline_access"))
			require.Equal(t, requested, slices.Contains(service.ConsentScopes, "offline_access"))
			require.Equal(t, []string{"offline_access", "a"}, consented, "the answer changed")
		})
	}
}

func TestRefusedOfflineAccessLeavesOutUnnamedResources(t *testing.T) {
	t.Parallel()

	req := consentedRequest(t, []string{"https://api/a"}, map[string]string{"https://api/a": "sh", "https://api/b": "sh", "https://api/c": "c"}, true)
	service := grantScopes(t, req, "sh", "c")
	require.Len(t, req.ValidatedResources.Resources.ApiResources(), 1)
	require.Equal(t, "https://api/a", req.ValidatedResources.Resources.ApiResources()[0].Name)
	for _, scope := range req.ValidatedResources.Resources.ApiScopes() {
		require.Equal(t, "sh", scope.Name)
	}
	require.Equal(t, []string{"sh"}, utils.Distinct(req.ValidatedResources.RawScopeValues()))
	require.ElementsMatch(t, []string{"sh", "c"}, utils.Distinct(service.ConsentScopes), "the remembered consent changed")
}
