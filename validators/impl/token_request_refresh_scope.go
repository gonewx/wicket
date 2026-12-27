// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// refreshedResources validates what a refresh token still authorizes, as
// request describes it, and narrows it to the scope parameter of the token
// request (RFC 6749 section 6).
//
// Scopes the client can no longer be granted are left out. When none but
// offline_access is left, or when offline_access itself is withdrawn, the
// refresh token authorizes nothing any more and the invalid_scope sentinel is
// returned. A scope parameter that names a scope outside the grant, or only
// scopes that are left out, is reported in InvalidScopes. A resource the
// token request names and none of whose scopes remains is reported in
// InvalidResourceGaps.
//
// RequestedScopes of the token request is set to the scopes this request may
// use, or to none when neither the scope parameter nor a withdrawn scope
// limits what the refresh token authorizes.
func (s *TokenRequestValidator) refreshedResources(ctx context.Context, request *validators_models.ResourceValidationRequest) (*validators_models.ResourceValidationResult, error) {
	parameter := s.validatedRequest.Raw.Get(wicket.TokenRequestScope)
	requested := utils.Distinct(utils.ParseScopesString(parameter))
	exceeding := utils.Except(requested, request.Scopes)
	if len(parameter) > s.Options.InputLengthRestrictions.Scope || len(exceeding) > 0 {
		s.Logger.Error("Scope of the refresh request exceeds the grant or the maximum length")
		refused := validators_models.NewResourceValidationResult()
		refused.InvalidScopes = []string{parameter}
		return refused, nil
	}

	result, err := s.ResourceValidator.ValidateRequestedResources(ctx, request)
	if err != nil {
		return nil, err
	}
	effective := requested
	if withdrawn := result.InvalidScopes; len(withdrawn) > 0 {
		remaining := *request
		remaining.Scopes = utils.Except(request.Scopes, withdrawn)
		if slices.Contains(withdrawn, wicket.StandardScopesOfflineAccess) || !grantsMoreThanOfflineAccess(remaining.Scopes) {
			return nil, wicket.TokenErrorsInvalidScope
		}
		if effective = remaining.Scopes; len(requested) > 0 {
			effective = utils.Except(requested, withdrawn)
		}
		invalidResources := result.InvalidResourceGaps
		if result, err = s.ResourceValidator.ValidateRequestedResources(ctx, &remaining); err != nil {
			return nil, err
		}
		// A resource that lost all its scopes only matters when it is asked for.
		result.InvalidResourceGaps = utils.Where(result.InvalidResourceGaps, func(name string) bool {
			return name == s.validatedRequest.RequestedResourceGap || slices.Contains(invalidResources, name)
		})
	}
	if len(result.InvalidScopes) > 0 || len(result.InvalidResourceGaps) > 0 {
		return result, nil
	}
	s.validatedRequest.RequestedScopes = effective
	if len(requested) == 0 {
		return result, nil
	}

	result = result.Filter(requested)
	if !grantsMoreThanOfflineAccess(result.RawScopeValues()) {
		result.InvalidScopes = requested
		return result, nil
	}
	if resource := s.validatedRequest.RequestedResourceGap; resource != "" {
		if len(result.FilterByResourceGap(resource).Resources.ApiResources()) == 0 {
			result.InvalidResourceGaps = []string{resource}
		}
	}
	return result, nil
}

func grantsMoreThanOfflineAccess(scopes []string) bool {
	return slices.ContainsFunc(scopes, func(scope string) bool { return scope != "" && scope != wicket.StandardScopesOfflineAccess })
}
