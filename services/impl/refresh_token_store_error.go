// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"github.com/gonewx/wicket/internal/refreshstore"
	responses_models "github.com/gonewx/wicket/responses/models"
)

// Fixed texts of the errors the refresh token issuance, validation and
// redemption paths report for a failed store call. A handle is a credential
// and a store may echo the key it was given, or its connection details, in
// its own error, so none of these texts varies with what a store returned.
const (
	refreshTokenReadFailureMessage            = "validate refresh token: refresh token store read failed"
	refreshTokenRevokeFailureMessage          = "revoke refresh tokens issued after a replayed one: refresh token store failed"
	refreshTokenStoreSuccessorFailureMessage  = "rotate refresh token: refresh token store failed to store the successor"
	refreshTokenConsumeRedeemedFailureMessage = "rotate refresh token: refresh token store failed to consume the redeemed token"
	refreshTokenUpdateFailureMessage          = "update refresh token: refresh token store update failed"
	refreshTokenCreateFailureMessage          = "create refresh token: refresh token store failed to store the token"
)

// Categories of the server side record of a failed refresh token store call.
const (
	refreshTokenStoreCategoryRead            = "read"
	refreshTokenStoreCategoryRevoke          = "revoke"
	refreshTokenStoreCategoryStoreSuccessor  = "store_successor"
	refreshTokenStoreCategoryConsumeRedeemed = "consume_redeemed"
	refreshTokenStoreCategoryUpdate          = "update"
	refreshTokenStoreCategoryCreate          = "create"
)

// refreshTokenStoreError reports a failed refresh token store call. Its text
// is fixed, while the store's own error stays reachable through errors.Is and
// errors.As.
type refreshTokenStoreError = refreshstore.Error

// storeFailure logs the failed store call redacted, put behind its fixed
// message by storeerr.Fixed where the store was called, at error level, with
// only its category, the client id when known and the Go type of the store's
// own error, and returns redacted. Neither the handle nor the store's error
// text is logged.
func (s *RefreshTokenService) storeFailure(redacted error, category string, clientId string) error {
	return refreshstore.Failure(s.logger, redacted, category, clientId)
}

// refreshTokenRequestClientId returns the id of the client redeeming the
// refresh token of request, or of the client it was issued to, or nothing.
func refreshTokenRequestClientId(request *responses_models.RefreshTokenUpdateRequest) string {
	if request == nil {
		return ""
	}
	if request.Client != nil {
		return request.Client.ClientId
	}
	if request.RefreshToken != nil {
		return request.RefreshToken.ClientId
	}
	return ""
}
