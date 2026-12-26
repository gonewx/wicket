// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package subjectrevocation

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// syncPoint runs a function once, at the first call that reaches it after it
// was set.
type syncPoint struct{ run atomic.Pointer[func()] }

func (p *syncPoint) set(run func()) { p.run.Store(&run) }

func (p *syncPoint) reach() {
	if run := p.run.Swap(nil); run != nil {
		(*run)()
	}
}

// steppedRefreshStore is the in-memory store with sync points around the
// writes of a refresh request and the removals of a revocation.
type steppedRefreshStore struct {
	*storage_impl.RefreshTokenStore
	beforeUpdate, beforeRemove, beforeRevocation syncPoint
}

func (s *steppedRefreshStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	s.beforeUpdate.reach()
	return s.RefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
}

func (s *steppedRefreshStore) RemoveRefreshToken(ctx context.Context, handle string) error {
	s.beforeRemove.reach()
	return s.RefreshTokenStore.RemoveRefreshToken(ctx, handle)
}

func (s *steppedRefreshStore) RemoveRefreshTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	s.beforeRevocation.reach()
	return s.RefreshTokenStore.RemoveRefreshTokensBySubject(ctx, subjectId)
}

func (s *steppedRefreshStore) RemoveRefreshTokensBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	s.beforeRevocation.reach()
	return s.RefreshTokenStore.RemoveRefreshTokensBySubjectAndClient(ctx, subjectId, clientId)
}

// steppedReferenceStore is the in-memory store with a sync point before the
// removals of a revocation.
type steppedReferenceStore struct {
	*storage_impl.ReferenceTokenStore
	beforeRevocation syncPoint
}

func (s *steppedReferenceStore) RemoveReferenceTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	s.beforeRevocation.reach()
	return s.ReferenceTokenStore.RemoveReferenceTokensBySubject(ctx, subjectId)
}

func (s *steppedReferenceStore) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	s.beforeRevocation.reach()
	return s.ReferenceTokenStore.RemoveReferenceTokens(ctx, subjectId, clientId)
}

type concurrentScene struct {
	*scene
	refreshStore   *steppedRefreshStore
	referenceStore *steppedReferenceStore
	handle         string
}

// forEveryRefresh runs test with a refresh token of alice, once for every
// consumption and every scope of the revocation.
func forEveryRefresh(t *testing.T, names []string, test func(t *testing.T, f *concurrentScene, client string)) {
	t.Helper()
	for _, name := range names {
		for scopeName, client := range revocations {
			t.Run(name+", "+scopeName, func(t *testing.T) {
				f := &concurrentScene{
					refreshStore:   &steppedRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
					referenceStore: &steppedReferenceStore{ReferenceTokenStore: storage_impl.NewReferenceTokenStore()},
				}
				f.scene = newScene(t, setup{usage: wicket.TokenUsageOneTimeOnly, consumption: consumptions[name], configure: func(cfg *di.ServerConfig) {
					cfg.SetRefreshTokenStore(f.refreshStore)
					cfg.SetReferenceTokenStore(f.referenceStore)
					cfg.SetHandleStorage(storage.HandleStorageHashed)
				}})
				require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
				f.handle = f.token(t, clientX, redeemCode(f.code(t, clientX))).get("refresh_token")
				test(t, f, client)
			})
		}
	}
}

// refreshed is the outcome of a refresh request that ran beside a test.
type refreshed struct {
	answer
	err error
}

func (f *concurrentScene) refreshNow() refreshed {
	got, err := f.send(integration_common.TokenEndpoint, clientX, redeemRefresh(f.handle))
	return refreshed{answer: got, err: err}
}

// requireNothingValid checks that the tokens a refresh request delivered are
// refused and that no refresh token of alice is left.
func (f *concurrentScene) requireNothingValid(t *testing.T, delivered refreshed) {
	t.Helper()
	require.NoError(t, delivered.err)
	require.Equal(t, http.StatusOK, delivered.status, "refresh exchange: %s", delivered.body)
	require.False(t, f.active(t, delivered.get("access_token")), "the delivered reference token")
	f.requireInvalidGrant(t, clientX, redeemRefresh(delivered.get("refresh_token")))
	f.requireNoRefreshTokenLeft(t)
}

func (f *concurrentScene) requireNoRefreshTokenLeft(t *testing.T) {
	t.Helper()
	f.requireInvalidGrant(t, clientX, redeemRefresh(f.handle))
	left, err := f.refreshStore.RefreshTokenStore.RemoveRefreshTokensBySubject(context.Background(), alice)
	require.NoError(t, err)
	require.Zero(t, left, "refresh tokens left in the store")
}

var everyConsumption = []string{"kept", "marked", "removed"}

// The refresh request completes after the revocation has started, right
// before the refresh tokens are removed: what it delivered is removed too.
func TestARefreshCompletedBeforeTheRemovalDeliversNothingValid(t *testing.T) {
	forEveryRefresh(t, everyConsumption, func(t *testing.T, f *concurrentScene, client string) {
		var delivered refreshed
		f.refreshStore.beforeRevocation.set(func() { delivered = f.refreshNow() })

		require.NoError(t, f.revoke(alice, client))

		f.requireNothingValid(t, delivered)
	})
}

// The refresh request has stored its tokens and is about to update the
// redeemed one when the refresh tokens are removed; the update then runs
// before the reference tokens are removed. The request is refused.
func TestARefreshOvertakenByTheRemovalIsRefused(t *testing.T) {
	forEveryRefresh(t, everyConsumption, func(t *testing.T, f *concurrentScene, client string) {
		reached, proceed, done := make(chan struct{}), make(chan struct{}), make(chan refreshed, 1)
		release := sync.OnceFunc(func() { close(proceed) })
		// The server waits for the request when it closes, also after a failure.
		t.Cleanup(release)
		f.refreshStore.beforeUpdate.set(func() {
			close(reached)
			<-proceed
		})
		var got refreshed
		f.referenceStore.beforeRevocation.set(func() {
			release()
			got = <-done
		})
		go func() { done <- f.refreshNow() }()
		<-reached

		require.NoError(t, f.revoke(alice, client))

		require.NoError(t, got.err)
		require.Equal(t, http.StatusBadRequest, got.status, "refresh exchange: %s", got.body)
		require.Equal(t, "invalid_grant", got.get("error"))
		f.requireNoRefreshTokenLeft(t)
	})
}

// The refresh request has updated the redeemed token and not removed it yet
// when the revocation runs.
func TestARevocationBetweenTheUpdateAndTheRemovalOfTheRedeemedToken(t *testing.T) {
	forEveryRefresh(t, []string{"removed"}, func(t *testing.T, f *concurrentScene, client string) {
		var revoked error
		f.refreshStore.beforeRemove.set(func() { revoked = f.revoke(alice, client) })

		delivered := f.refreshNow()

		require.NoError(t, revoked)
		f.requireNothingValid(t, delivered)
	})
}

// This shows why the refresh tokens go first: removing the reference tokens
// before them leaves the one a refresh request delivers in between.
func TestRemovingTheReferenceTokensFirstLeavesADeliveredOne(t *testing.T) {
	forEveryRefresh(t, everyConsumption, func(t *testing.T, f *concurrentScene, client string) {
		ctx := context.Background()
		require.NoError(t, f.referenceStore.RemoveReferenceTokens(ctx, alice, clientX))
		delivered := f.refreshNow()
		require.NoError(t, delivered.err)
		require.Equal(t, http.StatusOK, delivered.status, "refresh exchange: %s", delivered.body)
		_, err := f.refreshStore.RemoveRefreshTokensBySubject(ctx, alice)
		require.NoError(t, err)

		require.True(t, f.active(t, delivered.get("access_token")))
	})
}
