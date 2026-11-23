// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"fmt"
	"log/slog"

	responses_models "github.com/gonewx/wicket/responses/models"
)

// Fixed texts of the errors the refresh token validation and redemption paths
// report for a failed store call. A handle is a credential and a store may
// echo the key it was given, or its connection details, in its own error, so
// none of these texts varies with what a store returned.
const (
	refreshTokenReadFailureMessage            = "validate refresh token: refresh token store read failed"
	refreshTokenRevokeFailureMessage          = "revoke refresh tokens issued after a replayed one: refresh token store failed"
	refreshTokenStoreSuccessorFailureMessage  = "rotate refresh token: refresh token store failed to store the successor"
	refreshTokenConsumeRedeemedFailureMessage = "rotate refresh token: refresh token store failed to consume the redeemed token"
	refreshTokenUpdateFailureMessage          = "update refresh token: refresh token store update failed"
)

// Categories of the server side record of a failed refresh token store call.
const (
	refreshTokenStoreCategoryRead            = "read"
	refreshTokenStoreCategoryRevoke          = "revoke"
	refreshTokenStoreCategoryStoreSuccessor  = "store_successor"
	refreshTokenStoreCategoryConsumeRedeemed = "consume_redeemed"
	refreshTokenStoreCategoryUpdate          = "update"
)

// refreshTokenStoreError reports a failed refresh token store call. Its text
// is fixed, while the store's own error stays reachable through errors.Is and
// errors.As.
type refreshTokenStoreError struct {
	message string
	cause   error
}

func (e *refreshTokenStoreError) Error() string { return e.message }

func (e *refreshTokenStoreError) Unwrap() error { return e.cause }

// storeFailure logs the failed store call err at error level, with only its
// category, the client id when known and the Go type of err, and returns it
// behind the fixed message. Neither the handle nor the store's error text is
// logged.
func (s *RefreshTokenService) storeFailure(err error, message string, category string, clientId string) error {
	if s.logger != nil {
		attributes := make([]any, 0, 3)
		if clientId != "" {
			attributes = append(attributes, slog.String("clientId", clientId))
		}
		attributes = append(attributes,
			slog.String("category", category),
			slog.String("errorType", fmt.Sprintf("%T", err)),
		)
		s.logger.Error("Refresh token store failed", attributes...)
	}
	return &refreshTokenStoreError{message: message, cause: err}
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
