// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// slowStore is the in-memory store. Once slow is set, every read takes 5 ms
// unless its context ends, and the third one is reported on walking.
type slowStore struct {
	*storage_impl.RefreshTokenStore
	slow    atomic.Bool
	reads   atomic.Int64
	walking chan struct{}
}

func (s *slowStore) GetRefreshToken(ctx context.Context, key string) (*storage_models.RefreshToken, error) {
	if s.slow.Load() {
		if s.reads.Add(1) == 3 {
			close(s.walking)
		}
		select {
		case <-time.After(5 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.RefreshTokenStore.GetRefreshToken(ctx, key)
}

// The client disconnects while a replayed token is being answered, and the
// server is told to shut down right after: the shutdown waits until the newest
// token is revoked.
func TestReplayRevocationDuringShutdown(t *testing.T) {
	const redemptions = 100
	store := &slowStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore(), walking: make(chan struct{})}
	marked := new(services.RefreshTokenMarkedOnRedemption)
	f := newFixture(t, store, marked)
	replayed := f.issue(t, oneTimeClient)
	newest := replayed
	for range redemptions {
		newest = f.redeem(t, oneTimeClient, newest)
	}
	revoked := func() bool {
		record, err := store.RefreshTokenStore.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, newest))
		require.NoError(t, err)
		return record.ConsumedTime != nil
	}

	// The server of the pipeline closes the container as soon as a shutdown
	// begins, so the handler is served by one of its own.
	requests := make(chan context.Context, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Context()
		f.TestServer.Config.Handler.ServeHTTP(w, r)
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+listener.Addr().String()+integration_common.TokenEndpoint,
		strings.NewReader(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {oneTimeClient},
			"client_secret": {secret},
			"refresh_token": {replayed},
		}.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	store.slow.Store(true)
	answered := make(chan error, 1)
	go func() {
		response, err := http.DefaultClient.Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		answered <- err
	}()

	wait := func(name string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out: %s", name)
		}
	}
	wait("the walk down the chain", store.walking)
	disconnect()
	require.ErrorIs(t, <-answered, context.Canceled)
	wait("the server noticing the disconnect", (<-requests).Done())
	require.False(t, revoked(), "the revocation completed before the shutdown began")

	grace, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	require.NoError(t, server.Shutdown(grace))
	require.ErrorIs(t, <-served, http.ErrServerClosed)

	require.True(t, revoked(), "the shutdown did not wait for the revocation")
	store.slow.Store(false)
	newFixture(t, store, marked).requireRefused(t, oneTimeClient, newest)
}
