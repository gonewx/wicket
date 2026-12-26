// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// closingRequestStore is a host request store that notes when it is closed and
// lets a test hold a write.
type closingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	log  *closeRecorder
	hold chan struct{}
	// pool records the closing of other stores that share a resource with this
	// one: a write fails once one of them is closed.
	pool *closeRecorder
}

func (s *closingRequestStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	if s.hold != nil {
		<-s.hold
	}
	if s.pool != nil && len(s.pool.names()) > 0 {
		return errors.New("the shared pool is closed")
	}
	err := s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
	s.log.record("written")
	return err
}

func (s *closingRequestStore) Close() error {
	s.log.record("store closed")
	return nil
}

// heldTransport records a notification and answers it once release is closed.
type heldTransport struct {
	log     *closeRecorder
	release chan struct{}
}

func (h *heldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h.log.record("notified")
	select {
	case <-h.release:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	h.log.record("answered")
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// decisionRoot is a container with one pending ping request, whose host
// injects its store and its notification client after NewRoot.
type decisionRoot struct {
	*di.Root
	log       *closeRecorder
	store     *closingRequestStore
	transport *heldTransport
}

const decisionRequestId = "auth-request-id"

func newDecisionRoot(t *testing.T, configure ...func(*di.ServerConfig)) *decisionRoot {
	t.Helper()
	root, err := di.NewRoot()
	require.NoError(t, err)
	log := &closeRecorder{}
	r := &decisionRoot{
		Root:      root,
		log:       log,
		store:     &closingRequestStore{BackchannelAuthenticationRequestStore: storage_memory.NewMemoryBackchannelAuthenticationRequestStore(), log: log},
		transport: &heldTransport{log: log, release: make(chan struct{})},
	}
	cfg := root.ServerConfig()
	cfg.SetBackchannelAuthenticationRequestStore(r.store)
	cfg.SetBackchannelAuthenticationNotificationHttpClient(&http.Client{Transport: r.transport})
	cfg.AllowInMemoryFallback()
	cfg.SetHandleStorage(storage.HandleStorageHashed)
	for _, apply := range configure {
		apply(cfg)
	}
	cfg.Freeze()
	require.NoError(t, r.store.StoreBackchannelAuthenticationRequest(t.Context(), decisionRequestId, &storage_models.BackchannelAuthenticationRequest{
		RequestId:                  decisionRequestId,
		ClientId:                   "client1",
		RequestedScopes:            []string{"openid"},
		DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
		Status:                     storage_models.BackchannelAuthenticationRequestStatusPending,
		ExpirationTime:             time.Now().Add(5 * time.Minute),
		ClientNotificationToken:    "notification-token",
		ClientNotificationEndpoint: "https://client.example/ping",
	}))
	return r
}

func decisionSubject() *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice"))}),
	)))
}

func approve(service services.BackchannelAuthenticationDecisionService) error {
	return service.Approve(context.Background(), decisionRequestId, decisionSubject(), []string{"openid"})
}

// inBackground runs f and returns a function that reports whether it has
// returned once nothing else can make progress.
func inBackground(t *testing.T, f func() error) (returned func() bool) {
	t.Helper()
	var mu sync.Mutex
	done := false
	go func() {
		err := f()
		mu.Lock()
		defer mu.Unlock()
		done = true
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	}()
	return func() bool {
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		return done
	}
}

func TestDecisionServiceResolvesFromContainer(t *testing.T) {
	t.Parallel()

	root, err := di.NewRoot()
	require.NoError(t, err)
	require.NotNil(t, root.NewBackchannelAuthenticationDecisionService())
	require.NotNil(t, godi.GetRequired[services.BackchannelAuthenticationDecisionService](root))
	scope := root.CreateScope()
	require.NotNil(t, godi.GetRequired[services.BackchannelAuthenticationDecisionService](scope))
	require.NoError(t, scope.Close())
	require.NoError(t, root.Close())
}

func TestNotificationClientSetAfterRootIsUsed(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newDecisionRoot(t)
		close(r.transport.release)

		require.NoError(t, approve(r.NewBackchannelAuthenticationDecisionService()))
		synctest.Wait()

		require.Equal(t, []string{"written", "notified", "answered"}, r.log.names())
		require.NoError(t, r.Close())
	})
}

func TestRootCloseWaitsForPing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newDecisionRoot(t)
		scope := r.CreateScope()
		service := godi.GetRequired[services.BackchannelAuthenticationDecisionService](scope)
		require.NoError(t, approve(service))
		synctest.Wait()
		require.Equal(t, []string{"written", "notified"}, r.log.names())

		require.True(t, inBackground(t, scope.Close)(), "closing a request scope waits for nothing")
		rootClosed := inBackground(t, r.Close)
		require.False(t, rootClosed(), "Root.Close returned while a notification was in flight")
		require.True(t, inBackground(t, r.Close)(), "a second Root.Close waits for nothing")

		close(r.transport.release)
		require.True(t, rootClosed())
		require.Equal(t, []string{"written", "notified", "answered", "store closed"}, r.log.names())
		require.ErrorIs(t, approve(service), services.ErrBackchannelAuthenticationDecisionServiceClosed)
	})
}

func TestRootCloseKeepsRequestStoreOpenForDecisions(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newDecisionRoot(t)
		r.store.hold = make(chan struct{})
		service := r.NewBackchannelAuthenticationDecisionService()
		decided := inBackground(t, func() error { return approve(service) })
		require.False(t, decided())

		rootClosed := inBackground(t, r.Close)

		require.False(t, rootClosed(), "Root.Close returned while a decision was being written")
		require.False(t, slices.Contains(r.log.names(), "store closed"), "the store was closed while a decision was being written")
		close(r.store.hold)
		require.True(t, decided())
		close(r.transport.release)
		require.True(t, rootClosed())
		require.Equal(t, []string{"written", "notified", "answered", "store closed"}, r.log.names())
	})
}

// Stores of a host often share one connection pool, which the first of them to
// be closed closes. Whichever store that is, it stays open until the decisions
// in flight are written and notified.
func TestRootCloseKeepsSharedPoolOpenForDecisions(t *testing.T) {
	t.Parallel()

	for name := range rootCloseSeams(nil) {
		if name == "backchannel authentication request store" {
			continue // has a test of its own
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				pool := &closeRecorder{}
				seam := rootCloseSeams(pool)[name]
				r := newDecisionRoot(t, func(c *di.ServerConfig) { seam.set(c, seam.adapter) })
				seam.use(r.Root, t.Context())
				r.store.hold = make(chan struct{})
				r.store.pool = pool
				decided := inBackground(t, func() error { return approve(r.NewBackchannelAuthenticationDecisionService()) })
				require.False(t, decided())

				rootClosed := inBackground(t, r.Close)
				require.False(t, rootClosed(), "Root.Close returned while a decision was being written")
				// Not require: the decision and Root.Close still have to finish.
				assert.Empty(t, pool.names(), "the pool was closed while a decision was being written")

				close(r.store.hold)
				require.True(t, decided())
				assert.Empty(t, pool.names(), "the pool was closed while a notification was in flight")
				close(r.transport.release)
				require.True(t, rootClosed())
				require.Equal(t, []string{"written", "notified", "answered", "store closed"}, r.log.names())
				require.Equal(t, []string{name}, pool.names())
			})
		})
	}
}

// Building the container and deciding a request reads none of the other stores
// of the host: a store that was read would be closed with the container.
func TestDecisionReadsNoOtherStore(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		others := &closeRecorder{}
		r := newDecisionRoot(t, func(c *di.ServerConfig) {
			for name, seam := range rootCloseSeams(others) {
				if name != "backchannel authentication request store" {
					seam.set(c, seam.adapter)
				}
			}
		})
		close(r.transport.release)

		require.NoError(t, approve(r.NewBackchannelAuthenticationDecisionService()))
		require.NoError(t, r.Close())

		require.Equal(t, []string{"written", "notified", "answered", "store closed"}, r.log.names())
		require.Empty(t, others.names())
	})
}
