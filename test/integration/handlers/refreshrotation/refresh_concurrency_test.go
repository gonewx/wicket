// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// A client may redeem a refresh token that keeps its handle in several
// requests at once: every one of them is answered with the same handle and
// tokens of its own.
func TestParallelRefreshKeepsTheToken(t *testing.T) {
	const rounds, requests = 20, 20
	for name, tc := range map[string]struct {
		clientId    string
		consumption *services.RefreshTokenConsumption
	}{
		"undeclared one-time": {clientId: openIdOneTimeClient},
		"marked reuse":        {clientId: openIdReuseClient, consumption: new(services.RefreshTokenMarkedOnRedemption)},
		"sliding reuse":       {clientId: openIdSlidingClient},
	} {
		t.Run(name, func(t *testing.T) {
			f := newIdTokenFixture(t, tc.consumption)
			refresh := f.issueWith(t, tc.clientId, "openid api1 offline_access")
			for round := range rounds {
				statuses, bodies := make([]int, requests), make([]string, requests)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i := range requests {
					wg.Go(func() {
						<-start
						statuses[i], bodies[i] = f.tryExchange(tc.clientId, refresh)
					})
				}
				close(start)
				wg.Wait()
				issued := map[string]bool{}
				for i := range requests {
					require.Equal(t, http.StatusOK, statuses[i], "round %d: %s", round, bodies[i])
					require.Equal(t, refresh, gjson.Get(bodies[i], "refresh_token").String())
					f.requireIdToken(t, bodies[i])
					access := gjson.Get(bodies[i], "access_token").String()
					require.NotEmpty(t, access)
					issued[access] = true
				}
				require.Len(t, issued, requests, "every request receives its own access token")
			}
		})
	}
}

// tryExchange is exchange for a goroutine of the test: a request that fails is
// answered with status 0 and the error.
func (f *fixture) tryExchange(clientId string, refresh string) (int, string) {
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.TokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientId},
		"client_secret": {secret},
		"refresh_token": {refresh},
	})
	if err != nil {
		return 0, err.Error()
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, err.Error()
	}
	return response.StatusCode, string(body)
}

// contestedStore is the in-memory store with functions that run once each,
// before the next update and after the next update that meets a conflict.
type contestedStore struct {
	*storage_impl.RefreshTokenStore

	mu            sync.Mutex
	beforeUpdate  func()
	afterConflict func()
}

func (s *contestedStore) set(change func(*contestedStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *contestedStore) take(of func(*contestedStore) *func()) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := of(s)
	taken := *run
	*run = nil
	if taken == nil {
		return func() {}
	}
	return taken
}

func (s *contestedStore) UpdateRefreshToken(ctx context.Context, key string, token *storage_models.RefreshToken, expectedVersion int) error {
	s.take(func(s *contestedStore) *func() { return &s.beforeUpdate })()
	err := s.RefreshTokenStore.UpdateRefreshToken(ctx, key, token, expectedVersion)
	if errors.Is(err, storage.ErrVersionConflict) {
		s.take(func(s *contestedStore) *func() { return &s.afterConflict })()
	}
	return err
}

// The grants of the user are revoked while a refresh request is under way that
// another one has overtaken: the request is refused and brings nothing back.
func TestRefreshWhileTheUserIsRevoked(t *testing.T) {
	for name, afterConflict := range map[string]bool{
		"before the update":  false,
		"after the conflict": true,
	} {
		t.Run(name, func(t *testing.T) {
			store := &contestedStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
			f := newFixture(t, store, nil)
			refresh := f.issue(t, oneTimeClient)
			var overtaking int
			var revoked error
			ran := false
			revoke := func() {
				ran = true
				revoked = godi.GetRequired[services.PersistedGrantService](f.Root).RemoveAllGrantsAsync(context.Background(), "1", "", "")
			}
			store.set(func(s *contestedStore) {
				s.beforeUpdate = func() {
					overtaking, _ = f.tryExchange(oneTimeClient, refresh)
					if !afterConflict {
						revoke()
					}
				}
				if afterConflict {
					s.afterConflict = revoke
				}
			})

			f.requireRefused(t, oneTimeClient, refresh)

			require.Equal(t, http.StatusOK, overtaking, "the overtaking request")
			require.True(t, ran, "the revocation did not run")
			require.NoError(t, revoked)
			f.requireRefused(t, oneTimeClient, refresh)
			_, err := store.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, refresh))
			require.ErrorIs(t, err, storage.ErrNotFound, "the revoked record was recreated")
		})
	}
}
