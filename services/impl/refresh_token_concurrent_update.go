// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/internal/storeerr"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// concurrentlyUpdated answers an update in place that lost to another write
// of the same record. Without rotation the handle can be redeemed any number
// of times, so losing to another redemption is no reason to refuse: the record
// is read once more and its handle returned while it still authorizes what
// this request was validated for. Otherwise the request is refused. expected
// is the version the update asked for, and conflict its redacted error, which
// is the answer when the store is at fault.
//
// Nothing is written: what the other redemption stored stays, its access
// token and its lifetime included. A record revoked or removed in the
// meantime therefore cannot be brought back.
func (s *RefreshTokenService) concurrentlyUpdated(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest, expected int, conflict error) (string, error) {
	refused := fmt.Errorf("update refresh token: no longer valid: %w", storage.ErrVersionConflict)
	if request.Client == nil || request.RefreshToken == nil {
		return "", refused
	}
	current, err := s.store.GetRefreshToken(ctx, request.Handle)
	if errors.Is(err, storage.ErrNotFound) {
		return "", refused
	}
	if err != nil {
		return "", s.storeFailure(ctx, storeerr.Fixed(refreshTokenUpdateFailureMessage, err), refreshTokenStoreCategoryUpdate, request.Client.ClientId)
	}
	// A record that has not moved on was not updated concurrently: the store
	// does not keep the version, or answered the read from a stale copy.
	if current == nil || current.Version <= expected {
		return "", s.storeFailure(ctx, conflict, refreshTokenStoreCategoryUpdate, request.Client.ClientId)
	}
	now := s.now()
	backfillRefreshTokenLifetime(current, request.Client, now)
	if current.ConsumedTime != nil ||
		current.ClientId != request.Client.ClientId ||
		refreshTokenExpired(current, now) ||
		(current.DPoPKeyThumbprint != "" && dpop.ProofThumbprint(ctx) != current.DPoPKeyThumbprint) ||
		!sameRefreshTokenGrant(current, request.RefreshToken) {
		return "", refused
	}
	return request.Handle, nil
}

// sameRefreshTokenGrant reports whether two reads of a refresh token
// authorize the same: a redemption changes none of what is compared here.
func sameRefreshTokenGrant(a, b *storage_models.RefreshToken) bool {
	return a.SubjectId() == b.SubjectId() &&
		a.SessionId == b.SessionId &&
		a.DPoPKeyThumbprint == b.DPoPKeyThumbprint &&
		// No list of resources and an empty one differ: only the former
		// leaves the resources unrestricted.
		(a.AuthorizedResourceGaps == nil) == (b.AuthorizedResourceGaps == nil) &&
		sameElements(a.AuthorizedScopes, b.AuthorizedScopes) &&
		sameElements(a.AuthorizedResourceGaps, b.AuthorizedResourceGaps)
}

// sameElements compares two lists in any order.
func sameElements(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}
