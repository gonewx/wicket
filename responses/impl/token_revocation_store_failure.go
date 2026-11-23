// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import "github.com/gonewx/wicket/internal/refreshstore"

// Fixed texts of the errors the revocation of a refresh token reports for a
// failed refresh token store call. A handle is a credential and a store may
// echo the key it was given, or its connection details, in its own error, so
// none of these texts varies with what the store returned.
const (
	refreshTokenRevocationReadFailureMessage   = "revoke refresh token: refresh token store read failed"
	refreshTokenRevocationRemoveFailureMessage = "revoke refresh token: refresh token store failed to remove the token"
)

// Categories of the server side record of a failed refresh token store call
// during a revocation.
const (
	refreshTokenRevocationCategoryRead   = "revoke_read"
	refreshTokenRevocationCategoryRemove = "revoke_remove"
)

// refreshStoreFailure records the failed refresh token store call err for
// the client clientId and returns it behind the fixed message, see
// refreshstore.Failure.
func (g *TokenRevocationResponseGenerator) refreshStoreFailure(err error, message string, category string, clientId string) error {
	return refreshstore.Failure(g.logger, err, message, category, clientId)
}
