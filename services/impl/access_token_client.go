// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/tokenclaims"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// clientClaims returns the claims an access token for validated carries for its
// client: those of Client.Claims under Client.ClientClaimsPrefix. A token for a
// user carries them only while Client.AlwaysSendClientClaims is set, and never
// without a prefix: nothing would tell role=admin of the client from a role of
// the user.
func clientClaims(validated *validators_models.ValidatedRequest, forUser bool) []*claims.Claim {
	if validated == nil || validated.Client == nil {
		return nil
	}
	client := validated.Client
	if forUser && (!client.AlwaysSendClientClaims || client.ClientClaimsPrefix == "") {
		return nil
	}
	list := make([]*claims.Claim, 0, len(validated.ClientClaims))
	for _, claim := range validated.ClientClaims {
		if claim != nil && claim.Type != "" && tokenclaims.ClientMayName(client.ClientClaimsPrefix+claim.Type) {
			list = append(list, claims.NewClaim(claims.WithClaimType(client.ClientClaimsPrefix+claim.Type), claims.WithClaimValue(claim.Value)))
		}
	}
	return list
}

// withClientClaims adds the client claims whose name no claim of the user has in
// upper or lower case, so that a value of the client is never taken for one of the user.
func withClientClaims(user []*claims.Claim, request *responses_models.TokenCreationRequest) []*claims.Claim {
	added := slices.Clone(user)
	for _, claim := range clientClaims(request.ValidatedRequest, request.Subject != nil) {
		if !slices.ContainsFunc(user, func(other *claims.Claim) bool { return strings.EqualFold(other.Type, claim.Type) }) {
			added = append(added, claim)
		}
	}
	return added
}

// savedForUser reports whether the claims saved with a refresh token are those
// of a token for a user.
func savedForUser(saved []*claims.Claim, validated *validators_models.ValidatedRequest) bool {
	return validated != nil && validated.Subject != nil ||
		slices.ContainsFunc(saved, func(claim *claims.Claim) bool {
			return claim != nil && claim.Type == wicket.JwtClaimTypesSubject
		})
}
