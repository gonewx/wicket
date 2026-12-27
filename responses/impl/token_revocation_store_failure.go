// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"

	"github.com/gonewx/wicket/internal/refreshstore"
)

// Fixed texts of the errors a revocation reports for a failed refresh token
// store or reference token store call. A handle is a credential (and the
// submitted value may be a refresh token handle even when it is first looked
// up in the reference token store), and a store may echo the key it was
// given, or its connection details, in its own error, so none of these texts
// varies with what the store returned.
const (
	refreshTokenRevocationReadFailureMessage   = "revoke refresh token: refresh token store read failed"
	refreshTokenRevocationRemoveFailureMessage = "revoke refresh token: refresh token store failed to remove the token"

	referenceTokenRevocationReadFailureMessage      = "revoke access token: reference token store read failed"
	referenceTokenRevocationRemoveFailureMessage    = "revoke access token: reference token store failed to remove the token"
	referenceTokenRevocationRemoveAllFailureMessage = "revoke refresh token: reference token store failed to remove the reference tokens of the subject and client"
)

// Categories of the server side record of a failed store call during a
// revocation. The record of a reference token store failure keeps the
// message of the shared redaction (Refresh token store failed); its
// revoke_reference_* category tells the store and the call apart.
const (
	refreshTokenRevocationCategoryRead   = "revoke_read"
	refreshTokenRevocationCategoryRemove = "revoke_remove"

	referenceTokenRevocationCategoryRead      = "revoke_reference_read"
	referenceTokenRevocationCategoryRemove    = "revoke_reference_remove"
	referenceTokenRevocationCategoryRemoveAll = "revoke_reference_remove_all"
)

// refreshStoreFailure records the failed refresh token store or reference
// token store call redacted, put behind its fixed message by storeerr.Fixed
// where the store was called, for the client clientId and returns redacted,
// see refreshstore.Failure. Its callers do not know the request, so a failure
// is always logged as an error.
func (g *TokenRevocationResponseGenerator) refreshStoreFailure(redacted error, category string, clientId string) error {
	return refreshstore.Failure(context.Background(), g.logger, redacted, category, clientId)
}
