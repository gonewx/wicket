// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/internal/tokenclaims"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// reissuedAccessToken returns the access token issued from saved, the model
// stored with the refresh token of request: a copy that carries only the
// saved claims the granted resources still release, and of the scopes the
// refresh token was authorized for only those granted to request. saved is not
// changed, as the refresh token store may share it and it stays what later
// refreshes start from.
func (g *TokenResponseGenerator) reissuedAccessToken(ctx context.Context, request *validators_models.ValidatedTokenRequest, saved *storage_models.Token) (*storage_models.Token, error) {
	released, err := g.reissuedClaims(ctx, request, saved.Claims)
	if err != nil {
		return nil, err
	}
	issued := *saved
	issued.Claims = withoutUngrantedScopes(released, request)
	if issued.Audiences, err = g.grantedAudiences(ctx, request, saved.Audiences); err != nil {
		return nil, err
	}
	issued.AllowedSigningAlgorithms, err = g.reissuedAlgorithms(ctx, request, issued.Audiences)
	if err != nil {
		return nil, err
	}
	return &issued, nil
}

// reissuedAlgorithms returns the signing algorithms the API resources of
// audiences accept now. The saved audience may name resources outside the
// granted ones, such as a disabled one; these are looked up, and one that does
// not exist any more imposes no limit. A reference token is not signed.
func (g *TokenResponseGenerator) reissuedAlgorithms(ctx context.Context, request *validators_models.ValidatedTokenRequest, audiences []string) ([]string, error) {
	if request.AccessTokenType == wicket.AccessTokenTypeReference {
		return nil, nil
	}
	missing := slices.Clone(audiences)
	var resources []*storage_models.ApiResource
	if request.ValidatedResources != nil && request.ValidatedResources.Resources != nil {
		for _, resource := range request.ValidatedResources.Resources.ApiResources() {
			if resource != nil && resource.Resource != nil && slices.Contains(audiences, resource.Name) {
				resources = append(resources, resource)
				missing = slices.DeleteFunc(missing, func(name string) bool { return name == resource.Name })
			}
		}
	}
	if len(missing) > 0 {
		if g.resources == nil {
			return nil, errors.New("reissue access token: a resource store is required to look up its audience")
		}
		found, err := g.resources.FindApiResourcesByName(ctx, missing)
		if err != nil {
			return nil, storeerr.Wrap("reissue access token: find API resources", err)
		}
		resources = append(resources, found...)
	}
	return signing.AccessTokenAlgorithms(g.logger, request.ClientId, resources)
}

// withoutUngrantedScopes returns list without the scopes the refresh token of
// request was authorized for but request was not granted. Any other scope was
// written by the host's own token service and is kept.
func withoutUngrantedScopes(list []*claims.Claim, request *validators_models.ValidatedTokenRequest) []*claims.Claim {
	granted := request.ValidatedResources.RawScopeValues()
	return slices.DeleteFunc(slices.Clone(list), func(claim *claims.Claim) bool {
		scope, ok := claim.Value.(string)
		return ok && claim.Type == wicket.JwtClaimTypesScope &&
			slices.Contains(request.RefreshToken.AuthorizedScopes, scope) && !slices.Contains(granted, scope)
	})
}

// reissuedClaims asks the token service which saved claims the new token
// carries, and applies the default rule when it does not tell.
func (g *TokenResponseGenerator) reissuedClaims(ctx context.Context, request *validators_models.ValidatedTokenRequest, saved []*claims.Claim) ([]*claims.Claim, error) {
	if filter, ok := g.tokenService.(services.SavedTokenClaimsFilter); ok {
		return filter.FilterSavedTokenClaims(ctx, saved, &responses_models.TokenCreationRequest{
			ValidatedResources: request.ValidatedResources,
			ValidatedRequest:   request.ValidatedRequest,
		})
	}
	return tokenclaims.Reissuable(saved, tokenclaims.ForAccessToken(saved, request.ValidatedResources)), nil
}
