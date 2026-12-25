// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/utils"
)

// standaloneScopeNames returns the parsed names of the requested scopes that
// belong to none of the API resources of r, identity scopes included.
// offline_access is left out.
func (r *ResourceValidationResult) standaloneScopeNames() []string {
	var names []string
	for _, scope := range r.ParsedScopes {
		if scope.RawValue == wicket.StandardScopesOfflineAccess {
			continue
		}
		owned := false
		for _, resource := range r.Resources.ApiResources() {
			owned = owned || utils.Contains(resource.Scopes, scope.ParsedName)
		}
		if !owned {
			names = append(names, scope.ParsedName)
		}
	}
	return names
}
