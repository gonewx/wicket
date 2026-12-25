// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// scopesOfSelectedResources returns the scopes of parsed without those that
// belong only to API resources of all that are not in selected (RFC 8707
// §2.2). Identity scopes, offline_access and scopes that belong to no
// resource of all are kept. Scopes are compared by their parsed name.
func scopesOfSelectedResources(
	parsed []*validators_models.ParsedScopeValue,
	identities map[string]*storage_models.IdentityResource,
	all, selected []*storage_models.ApiResource,
) []*validators_models.ParsedScopeValue {
	kept := make([]*validators_models.ParsedScopeValue, 0, len(parsed))
	for _, scope := range parsed {
		if scope == nil {
			continue
		}
		name := scope.ParsedName
		if name == "" {
			name = scope.RawValue
		}
		names := []string{name}
		_, identity := identities[name]
		if identity || name == wicket.StandardScopesOfflineAccess ||
			anyResourceHasScope(selected, names) || !anyResourceHasScope(all, names) {
			kept = append(kept, scope)
		}
	}
	return kept
}

func anyResourceHasScope(resources []*storage_models.ApiResource, scopes []string) bool {
	for _, resource := range resources {
		if apiResourceHasScope(resource, scopes) {
			return true
		}
	}
	return false
}
