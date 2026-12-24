// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"slices"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/tokenclaims"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// reissuedAccessToken returns the access token issued from saved, the model
// stored with the refresh token of request: a copy that carries only the
// saved claims the granted resources still release. saved is not changed, as
// the refresh token store may share it and it stays what later refreshes
// start from.
func (g *TokenResponseGenerator) reissuedAccessToken(ctx context.Context, request *validators_models.ValidatedTokenRequest, saved *storage_models.Token) (*storage_models.Token, error) {
	released, err := g.reissuedClaims(ctx, request, saved.Claims)
	if err != nil {
		return nil, err
	}
	issued := *saved
	issued.Claims = released
	issued.Audiences = slices.Clone(saved.Audiences)
	issued.AllowedSigningAlgorithms = slices.Clone(saved.AllowedSigningAlgorithms)
	return &issued, nil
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
