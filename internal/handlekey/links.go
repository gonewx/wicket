// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlekey

import (
	"context"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// A redeemed refresh token links to the one issued in its place through
// RotatedTo. The link is the key the successor is stored under, which with
// storage.HandleStorageRaw and in records of earlier versions is the handle
// itself. Following a link uses such a key directly, which nothing taken from
// a request may do: the functions below are for RotatedTo only.

// RefreshTokenLink returns the link to the refresh token stored in store under
// handle: its key when store is a decorator of this package, the handle
// otherwise.
func RefreshTokenLink(store storage.RefreshTokenStore, handle string) string {
	if decorated, ok := store.(*RefreshTokenStore); ok {
		return decorated.keys.of(storage.HandleKindRefreshToken, handle).store
	}
	return handle
}

// SameRefreshToken returns a value that two links to one refresh token, or its
// handle and a link to it, have in common.
func SameRefreshToken(link string) string {
	if storage.IsHandleKey(link) {
		return link
	}
	return storage.HandleKey(storage.HandleKindRefreshToken, link)
}

// LinkedRefreshTokens returns the view of store that reads and updates refresh
// tokens by link in place of the handle.
func LinkedRefreshTokens(store storage.RefreshTokenStore) storage.RefreshTokenStore {
	if decorated, ok := store.(*RefreshTokenStore); ok {
		return linkedRefreshTokenStore{decorated}
	}
	return store
}

type linkedRefreshTokenStore struct{ *RefreshTokenStore }

func (s linkedRefreshTokenStore) GetRefreshToken(ctx context.Context, link string) (*models.RefreshToken, error) {
	if !storage.IsHandleKey(link) {
		return s.RefreshTokenStore.GetRefreshToken(ctx, link)
	}
	record, err := s.RefreshTokenStore.RefreshTokenStore.GetRefreshToken(ctx, link)
	if err == nil && record == nil {
		return nil, storage.ErrNotFound
	}
	return record, err
}

func (s linkedRefreshTokenStore) UpdateRefreshToken(ctx context.Context, link string, data *models.RefreshToken, expectedVersion int) error {
	if !storage.IsHandleKey(link) {
		return s.RefreshTokenStore.UpdateRefreshToken(ctx, link, data, expectedVersion)
	}
	return s.RefreshTokenStore.RefreshTokenStore.UpdateRefreshToken(ctx, link, data, expectedVersion)
}
