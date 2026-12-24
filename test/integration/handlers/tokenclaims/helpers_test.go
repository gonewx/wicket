// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"slices"

	"github.com/gonewx/wicket/claims"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func authorizeRequest(client, responseType, scope string) *integration_common.AuthorizeUrl {
	return &integration_common.AuthorizeUrl{
		ClientId: client, ResponseType: responseType, Scope: scope, RedirectUri: redirectUri, State: "state", Nonce: "request-nonce",
	}
}

// withoutConfirmation is alice without the cnf claim, and with extra ones.
func withoutConfirmation(extra ...*claims.Claim) *claims.ClaimsPrincipal {
	list := slices.DeleteFunc(alice(extra...).Claims(), func(claim *claims.Claim) bool { return claim.Type == "cnf" })
	return principal(list...)
}
