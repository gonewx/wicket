// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"log/slog"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// SetAudienceResourceStore sets the store in which the handler looks up the
// API resources a token's audience names. With it, a token issued to an API
// resource with RequireResourceGap is inactive to every API resource its
// audience does not name. The composition root always calls it.
//
// A host that builds the handler itself has to call it: without a store, or
// with a nil one, the handler does not check the audience for isolated API
// resources, and only a caller that is isolated itself is held to the
// audience. The handler then logs one warning, the first time a lookup would
// have been needed; with a nil logger there is no notice at all.
//
// Call it before the handler serves requests.
func (h *IntrospectionHandler) SetAudienceResourceStore(resources storage.ResourceStore) {
	h.audienceResources = resources
}

// audienceAllows reports whether api may learn about a token with
// tokenClaims. An API resource the audience names may. An isolated one it does
// not name may not, and neither may any other one when the audience names an
// isolated API resource. An error means that the API resources of the audience
// could not be read.
func (h *IntrospectionHandler) audienceAllows(ctx context.Context, api *storage_models.ApiResource, tokenClaims []*claims.Claim) (bool, error) {
	audience := audienceNames(tokenClaims)
	if slices.Contains(audience, apiResourceName(api)) {
		return true, nil
	}
	if api.RequireResourceGap {
		return false, nil
	}
	if len(audience) == 0 {
		return true, nil
	}
	if h.audienceResources == nil {
		h.warnAudienceUnchecked()
		return true, nil
	}
	resources, err := h.audienceResources.FindApiResourcesByName(ctx, audience)
	if err != nil {
		return false, storeerr.Wrap("find API resources of the token audience", err)
	}
	for _, resource := range resources {
		// A disabled API resource counts as well: disabling it must not widen
		// who can use the tokens issued to it.
		if resource != nil && resource.RequireResourceGap && slices.Contains(audience, apiResourceName(resource)) {
			return false, nil
		}
	}
	return true, nil
}

// refuseIntrospection logs that api may not learn about the token and returns
// the result of an inactive one. validated belongs to the host's validator and
// is left as it is.
func (h *IntrospectionHandler) refuseIntrospection(api *storage_models.ApiResource, validated *validators_models.IntrospectionRequestValidationResult) *validators_models.IntrospectionRequestValidationResult {
	if h.logger != nil {
		h.logger.Warn("Introspection refused: the token is not issued for the API resource that asks", slog.String("api", apiResourceName(api)))
	}
	refused := validators_models.NewIntrospectionRequestValidationResult()
	refused.Token = validated.Token
	refused.Api = api
	refused.Parameters = validated.Parameters
	return refused
}

// warnAudienceUnchecked logs once per handler that it has no resource store.
func (h *IntrospectionHandler) warnAudienceUnchecked() {
	if h.logger == nil {
		return
	}
	h.audienceUnchecked.Do(func() {
		h.logger.Warn("Introspection does not check whether the token audience names isolated API resources: call SetAudienceResourceStore")
	})
}

// apiResourceName returns the name of api, or "" when it carries none.
func apiResourceName(api *storage_models.ApiResource) string {
	if api == nil || api.Resource == nil {
		return ""
	}
	return api.Name
}

// audienceNames returns the distinct, non-empty strings of the aud claims,
// each of which holds a string or a list. Values of other types are left out.
func audienceNames(tokenClaims []*claims.Claim) []string {
	var names []string
	add := func(value any) {
		if name, ok := value.(string); ok && name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, claim := range tokenClaims {
		if claim == nil || claim.Type != wicket.JwtClaimTypesAudience {
			continue
		}
		switch value := claim.Value.(type) {
		case []string:
			for _, item := range value {
				add(item)
			}
		case []any:
			for _, item := range value {
				add(item)
			}
		default:
			add(value)
		}
	}
	return names
}
