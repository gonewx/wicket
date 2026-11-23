// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"

	"github.com/gonewx/wicket"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
)

// reuseUpdateRequest is an update in place: the client reuses its refresh
// tokens, so the service never rotates.
func reuseUpdateRequest(handle string, version int) *responses_models.RefreshTokenUpdateRequest {
	client := models.NewClient()
	client.ClientId = "reuse"
	client.RefreshTokenUsage = wicket.TokenUsageReUse
	token := models.NewRefreshToken()
	token.ClientId = client.ClientId
	token.Version = version
	return &responses_models.RefreshTokenUpdateRequest{Handle: handle, Client: client, RefreshToken: token}
}

// A record removed between validation and the update in place is answered
// as already redeemed, as the rotation answers it.
func TestRefreshTokenUpdateInPlaceMapsRemovedRecordToVersionConflict(t *testing.T) {
	t.Parallel()

	service := NewRefreshTokenService(sentinelRefreshStore{}, nil)
	handle, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("gone", 1))
	if !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("update of a removed record: err = %v, want ErrVersionConflict", err)
	}
	if handle != "" {
		t.Fatalf("update of a removed record answered handle %q", handle)
	}
}

// The in-memory store has no record under the handle: the update fails as
// already redeemed and does not recreate the record.
func TestRefreshTokenUpdateInPlaceDoesNotReviveRemovedRecord(t *testing.T) {
	t.Parallel()

	store := storage_impl.NewRefreshTokenStore()
	service := NewRefreshTokenService(store, nil)
	_, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("gone", 0))
	if !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("err = %v, want ErrVersionConflict", err)
	}
	if _, err := store.GetRefreshToken(context.Background(), "gone"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("the removed record was recreated: err = %v", err)
	}
}

// Every other store failure surfaces behind a fixed text, with the store's
// error still reachable.
func TestRefreshTokenUpdateInPlacePassesOtherFailuresThrough(t *testing.T) {
	t.Parallel()

	service := NewRefreshTokenService(failingRefreshStore{}, nil)
	_, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("handle", 1))
	var storeErr *refreshTokenStoreError
	if !errors.As(err, &storeErr) || err.Error() != refreshTokenUpdateFailureMessage {
		t.Fatalf("err = %v, want the store failure behind the fixed update text", err)
	}
	if cause := errors.Unwrap(err); cause == nil || cause.Error() != "store unavailable" {
		t.Fatalf("cause = %v, want the store failure", cause)
	}
	if errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("a store failure was answered as a version conflict: %v", err)
	}
	if errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("a store failure was answered as not found: %v", err)
	}
}

// A version conflict reported by the store is returned as it is.
func TestRefreshTokenUpdateInPlacePassesVersionConflictThrough(t *testing.T) {
	t.Parallel()

	store := storage_impl.NewRefreshTokenStore()
	if err := store.StoreRefreshToken(context.Background(), "handle", models.NewRefreshToken()); err != nil {
		t.Fatal(err)
	}
	service := NewRefreshTokenService(store, nil)
	_, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("handle", 99))
	if !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("err = %v, want ErrVersionConflict", err)
	}
}

// The update in place keeps the handle.
func TestRefreshTokenUpdateInPlaceKeepsHandle(t *testing.T) {
	t.Parallel()

	store := storage_impl.NewRefreshTokenStore()
	if err := store.StoreRefreshToken(context.Background(), "handle", models.NewRefreshToken()); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetRefreshToken(context.Background(), "handle")
	if err != nil {
		t.Fatal(err)
	}
	service := NewRefreshTokenService(store, nil)
	handle, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("handle", stored.Version))
	if err != nil {
		t.Fatalf("update in place: %v", err)
	}
	if handle != "handle" {
		t.Fatalf("handle = %q, want the redeemed handle", handle)
	}
}
