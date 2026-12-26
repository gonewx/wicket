// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlekey

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
)

func TestRefreshTokenLinkIsTheKeyOfTheSuccessor(t *testing.T) {
	hashed := storage.HandleKey(storage.HandleKindRefreshToken, handle)
	for _, mode := range allModes {
		want := hashed
		if mode == storage.HandleStorageRaw {
			want = handle
		}
		store := NewRefreshTokenStore(storage_impl.NewRefreshTokenStore(), keysIn(mode))
		if got := RefreshTokenLink(store, handle); got != want {
			t.Errorf("%s: link %q, want %q", modeName(mode), got, want)
		}
		if got, want := RefreshTokenLink(store, "票据"), storage.HandleKey(storage.HandleKindRefreshToken, "票据"); got != want {
			t.Errorf("%s: link %q, want %q", modeName(mode), got, want)
		}
	}
	if got := RefreshTokenLink(storage_impl.NewRefreshTokenStore(), handle); got != handle {
		t.Errorf("link in a store that is not decorated %q, want the handle", got)
	}
	if SameRefreshToken(handle) != SameRefreshToken(hashed) {
		t.Error("the two forms of a link are told apart")
	}
	if SameRefreshToken(handle) == SameRefreshToken("another") {
		t.Error("links to different tokens are taken for one")
	}
}

func TestLinkedRefreshTokens(t *testing.T) {
	ctx := context.Background()
	hashed := storage.HandleKey(storage.HandleKindRefreshToken, handle)
	for _, mode := range allModes {
		t.Run(modeName(mode), func(t *testing.T) {
			for _, silent := range []bool{false, true} {
				rows := newTable(hashed)
				rows.silent = silent
				links := LinkedRefreshTokens(NewRefreshTokenStore(fakeRefreshTokens{table: rows}, keysIn(mode)))
				if _, err := links.GetRefreshToken(ctx, hashed); err != nil {
					t.Fatalf("read by a hashed link: %v", err)
				}
				if err := links.UpdateRefreshToken(ctx, hashed, nil, 1); err != nil {
					t.Fatalf("update by a hashed link: %v", err)
				}
				if got := rows.called(); !slices.Equal(got, []string{hashed, hashed}) {
					t.Fatalf("the store was called with %q", got)
				}
				// The record moved to the hashed key, the link to it did not.
				if _, err := links.GetRefreshToken(ctx, handle); err != nil {
					t.Fatalf("read by an unhashed link: %v", err)
				}
				if err := links.UpdateRefreshToken(ctx, handle, nil, 2); err != nil {
					t.Fatalf("update by an unhashed link: %v", err)
				}
				unknown := storage.HandleKey(storage.HandleKindRefreshToken, "another")
				if record, err := links.GetRefreshToken(ctx, unknown); record != nil || !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("read by a link to no record = %v, %v", record, err)
				}
			}
		})
	}
}
