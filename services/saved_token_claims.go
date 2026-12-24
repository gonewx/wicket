// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package services

import (
	"context"

	"github.com/gonewx/wicket/claims"
	responses_models "github.com/gonewx/wicket/responses/models"
)

// SavedTokenClaimsFilter is an optional capability of a TokenService. The
// refresh token grant uses it when it issues an access token from the claims
// saved with the refresh token instead of assembling it anew.
//
// A host that wraps the TokenService must forward this method. Without it the
// saved claims are narrowed by the default rule: neither the host's own
// ClaimsService nor ServerConfig.AllowUnscopedTokenClaims has any effect on
// such a refresh.
type SavedTokenClaimsFilter interface {
	// FilterSavedTokenClaims returns those of saved the token issued for
	// request may carry. It only leaves claims out: it adds none, keeps the
	// order and does not change saved. The claims come from saved alone;
	// request provides the granted resources and the validated request, and
	// its Subject is not used. An error refuses issuing the token.
	FilterSavedTokenClaims(ctx context.Context, saved []*claims.Claim, request *responses_models.TokenCreationRequest) ([]*claims.Claim, error)
}
