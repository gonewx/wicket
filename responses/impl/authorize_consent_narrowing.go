// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// grantedResources returns the validated resources of req narrowed to the
// scopes the user consented to. offline_access counts as consented to only
// when the request asked for it.
func grantedResources(req *validators_models.ValidatedAuthorizeRequest, consented []string) *validators_models.ResourceValidationResult {
	if !utils.Contains(req.ValidatedResources.RawScopeValues(), wicket.StandardScopesOfflineAccess) {
		consented = utils.Where(consented, func(scope string) bool { return scope != wicket.StandardScopesOfflineAccess })
	}
	return req.ValidatedResources.Filter(consented)
}

// narrowRequest makes granted the validated resources of req and drops the
// requested resources none of whose scopes was granted, so that the code
// issued for req stays redeemable (RFC 8707 §2.2). The order of the requested
// resources is kept and the request parameters are not changed. Resources the
// request did not name leave it when the user refused the offline_access that
// had included them.
func narrowRequest(req *validators_models.ValidatedAuthorizeRequest, granted *validators_models.ResourceValidationResult) {
	refusedOffline := utils.Contains(req.ValidatedResources.RawScopeValues(), wicket.StandardScopesOfflineAccess) &&
		!utils.Contains(granted.RawScopeValues(), wicket.StandardScopesOfflineAccess)
	req.ValidatedResources = granted
	if len(req.RequestedResourceIndiators) == 0 {
		return
	}
	if refusedOffline {
		req.ValidatedResources = onlyNamedResources(granted, req.RequestedResourceIndiators)
	}
	names := map[string]bool{}
	for _, resource := range granted.Resources.ApiResources() {
		names[resource.Name] = true
	}
	req.RequestedResourceIndiators = utils.Where(req.RequestedResourceIndiators, func(name string) bool { return names[name] })
}

// onlyNamedResources returns granted without the API resources that are not in
// named and without the scopes that belong only to those. Identity scopes and
// scopes that belong to no API resource are kept.
func onlyNamedResources(granted *validators_models.ResourceValidationResult, named []string) *validators_models.ResourceValidationResult {
	var kept []*storage_models.ApiResource
	keptScopes, droppedScopes := map[string]bool{}, map[string]bool{}
	// An API resource may list an identity scope as well.
	for _, identity := range granted.Resources.IdentityResources() {
		keptScopes[identity.Name] = true
	}
	for _, resource := range granted.Resources.ApiResources() {
		scopes := droppedScopes
		if utils.Contains(named, resource.Name) {
			kept = append(kept, resource)
			scopes = keptScopes
		}
		for _, scope := range resource.Scopes {
			scopes[scope] = true
		}
	}
	var values []string
	for _, scope := range granted.ParsedScopes {
		if keptScopes[scope.ParsedName] || !droppedScopes[scope.ParsedName] {
			values = append(values, scope.RawValue)
		}
	}
	// Filter keeps every resource that has a kept scope, also those that only
	// share it.
	result := granted.Filter(values)
	result.Resources = storage_models.NewResources(
		storage_models.WithResourcesOfflineAccess(result.Resources.OfflineAccess),
		storage_models.WithResourcesIdentityResources(result.Resources.IdentityResources()),
		storage_models.WithResourcesApiResources(kept),
		storage_models.WithResourcesApiScopes(result.Resources.ApiScopes()),
	)
	return result
}
