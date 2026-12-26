// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// removingStore removes a record right after the next read of it once
// armed, so that the redemption validates a record that is gone by the time
// it is updated: a revocation or a concurrent removal landing between the
// two.
type removingStore struct {
	*storage_impl.RefreshTokenStore
	armed atomic.Bool
}

func (s *removingStore) GetRefreshToken(ctx context.Context, handle string) (*storage_models.RefreshToken, error) {
	token, err := s.RefreshTokenStore.GetRefreshToken(ctx, handle)
	if err == nil && s.armed.CompareAndSwap(true, false) {
		if removeErr := s.RefreshTokenStore.RemoveRefreshToken(ctx, handle); removeErr != nil {
			return nil, removeErr
		}
	}
	return token, err
}

// A refresh token updated in place and removed after validation is refused
// with invalid_grant, as a rotated one is, and stays removed.
func TestRefreshTokenRemovedAfterValidation(t *testing.T) {
	cases := map[string]*services.RefreshTokenConsumption{
		"undeclared": nil,
		"marked":     new(services.RefreshTokenMarkedOnRedemption),
	}
	for name, consumption := range cases {
		t.Run(name, func(t *testing.T) {
			store := &removingStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
			f := newFixture(t, store, consumption)
			refresh := f.issue(t, reuseClient)
			require.Equal(t, refresh, f.redeem(t, reuseClient, refresh), "the handle is kept")

			store.armed.Store(true)
			status, body := f.exchange(t, reuseClient, refresh)
			require.False(t, store.armed.Load(), "the redemption did not read the record")
			require.Equal(t, http.StatusBadRequest, status, "refresh exchange: %s", body)
			require.Equal(t, "invalid_grant", gjson.Get(body, "error").String(), body)
			require.NotContains(t, body, "removed since validation", "the response echoes the internal error")
			for _, field := range []string{"access_token", "refresh_token"} {
				require.Empty(t, gjson.Get(body, field).String(), "the refused redemption answered %s: %s", field, body)
			}

			_, err := store.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, refresh))
			require.ErrorIs(t, err, storage.ErrNotFound, "the removed record was recreated")
		})
	}
}
