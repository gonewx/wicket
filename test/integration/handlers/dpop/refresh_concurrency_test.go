// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// send posts values with proof to the token endpoint. Unlike token it may be
// called from any goroutine.
func (s *scene) send(ctx context.Context, values url.Values, proof string) (reply, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenEndpoint(), strings.NewReader(values.Encode()))
	if err != nil {
		return reply{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, proof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return reply{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return reply{status: response.StatusCode, body: string(body), header: response.Header}, err
}

// The refresh token of a public client, bound to its proof key, under
// concurrent requests with that key and with another one.
func TestBoundRefreshTokenUnderConcurrency(t *testing.T) {
	t.Run("refresh", func(t *testing.T) {
		const rounds, requests = 5, 20
		s := newRotationScene(t, services.RefreshTokenKeptOnRedemption)
		key, other := newProofKey(t), newProofKey(t)
		issued := s.token(passwordRequest(publicClientId), s.proof(key, proofSpec{}))
		s.requireIssued("issue", issued, false)
		refreshToken := issued.field("refresh_token")
		require.NotEmpty(t, refreshToken)

		for range rounds {
			// Every other request has a proof of the other key.
			proofs := make([]string, requests)
			for i := range proofs {
				proofs[i] = s.proof([]proofKey{key, other}[i%2], proofSpec{})
			}
			replies, errs := make([]reply, requests), make([]error, requests)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range requests {
				wg.Go(func() {
					<-start
					replies[i], errs[i] = s.send(context.Background(), refreshRequest(publicClientId, refreshToken), proofs[i])
				})
			}
			close(start)
			wg.Wait()
			for i := range requests {
				require.NoError(t, errs[i])
				if i%2 == 1 {
					requireError(t, "another key", replies[i], "invalid_grant")
					continue
				}
				require.Equal(t, key.thumbprint(), s.requireIssued("the key", replies[i], false)["jkt"])
				require.Equal(t, refreshToken, replies[i].field("refresh_token"))
			}
		}
	})

	// Only a replay with the key revokes, and it does so after the client has
	// disconnected as well.
	t.Run("replay", func(t *testing.T) {
		const redemptions = 50
		store := &slowRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore(), walking: make(chan struct{})}
		s := newRotationScene(t, services.RefreshTokenMarkedOnRedemption, func(cfg *di.ServerConfig) {
			cfg.SetRefreshTokenStore(store)
			cfg.SetHandleStorage(storage.HandleStorageHashed)
		})
		key, other := newProofKey(t), newProofKey(t)
		record := func(handle string) *storage_models.RefreshToken {
			token, err := store.RefreshTokenStore.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, handle))
			require.NoError(t, err)
			return token
		}
		issued := s.token(passwordRequest(publicClientId), s.proof(key, proofSpec{}))
		s.requireIssued("issue", issued, false)
		replayed := issued.field("refresh_token")
		newest := replayed
		for range redemptions {
			next := s.token(refreshRequest(publicClientId, newest), s.proof(key, proofSpec{}))
			s.requireIssued("rotate", next, false)
			newest = next.field("refresh_token")
		}

		before := record(replayed)
		requireError(t, "replay with another key", s.token(refreshRequest(publicClientId, replayed), s.proof(other, proofSpec{})), "invalid_grant")
		require.Equal(t, before, record(replayed))
		require.Nil(t, record(newest).ConsumedTime, "a replay with another key revoked the newest token")

		proof := s.proof(key, proofSpec{})
		ctx, disconnect := context.WithCancel(context.Background())
		defer disconnect()
		store.slow.Store(true)
		answered := make(chan error, 1)
		go func() {
			_, err := s.send(ctx, refreshRequest(publicClientId, replayed), proof)
			answered <- err
		}()
		select {
		case <-store.walking:
		case <-time.After(10 * time.Second):
			t.Fatal("the replay did not start to walk down the chain")
		}
		disconnect()
		require.ErrorIs(t, <-answered, context.Canceled)
		require.Nil(t, record(newest).ConsumedTime, "the revocation completed before the client disconnected")
		require.Eventually(t, func() bool { return record(newest).ConsumedTime != nil }, 10*time.Second, 5*time.Millisecond,
			"the newest token is still valid")
		store.slow.Store(false)
		requireError(t, "the newest token", s.token(refreshRequest(publicClientId, newest), s.proof(key, proofSpec{})), "invalid_grant")
	})
}

// slowRefreshStore is the in-memory store. Once slow is set, every read takes
// 5 ms unless its context ends, and the third one is reported on walking.
type slowRefreshStore struct {
	*storage_impl.RefreshTokenStore
	slow    atomic.Bool
	reads   atomic.Int64
	walking chan struct{}
}

func (s *slowRefreshStore) GetRefreshToken(ctx context.Context, key string) (*storage_models.RefreshToken, error) {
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
