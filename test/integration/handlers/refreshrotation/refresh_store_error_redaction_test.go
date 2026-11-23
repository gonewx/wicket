// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// redactionSecret stands for what a store may put in its own error text: its
// connection details.
const redactionSecret = "dsn=postgres://user:hunter2@db/refresh"

// echoingStoreError is a store error echoing the handle it was given and the
// store's connection details.
type echoingStoreError struct{ handle string }

func (e *echoingStoreError) Error() string {
	return "refresh token store: " + redactionSecret + " handle=" + e.handle
}

// faultyStore is the in-memory store whose reads of chosen handles, writes
// and updates fail on demand with an echoing error, and which records the
// handles stored through it.
type faultyStore struct {
	*storage_impl.RefreshTokenStore

	mu         sync.Mutex
	failGet    map[string]bool
	failStore  bool
	failUpdate bool
	stored     []string
}

func newFaultyStore() *faultyStore {
	return &faultyStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore(), failGet: map[string]bool{}}
}

func (s *faultyStore) set(change func(*faultyStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *faultyStore) GetRefreshToken(ctx context.Context, handle string) (*storage_models.RefreshToken, error) {
	s.mu.Lock()
	fail := s.failGet[handle]
	s.mu.Unlock()
	if fail {
		return nil, &echoingStoreError{handle: handle}
	}
	return s.RefreshTokenStore.GetRefreshToken(ctx, handle)
}

func (s *faultyStore) StoreRefreshToken(ctx context.Context, handle string, token *storage_models.RefreshToken) error {
	s.mu.Lock()
	fail := s.failStore
	if !fail {
		s.stored = append(s.stored, handle)
	}
	s.mu.Unlock()
	if fail {
		return &echoingStoreError{handle: handle}
	}
	return s.RefreshTokenStore.StoreRefreshToken(ctx, handle, token)
}

func (s *faultyStore) UpdateRefreshToken(ctx context.Context, handle string, token *storage_models.RefreshToken, expectedVersion int) error {
	s.mu.Lock()
	fail := s.failUpdate
	s.mu.Unlock()
	if fail {
		return &echoingStoreError{handle: handle}
	}
	return s.RefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
}

func (s *faultyStore) storedHandles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.stored...)
}

// logBuffer is a bytes.Buffer safe for the server's concurrent writes.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A refresh token store failure at the token endpoint is answered with the
// fixed 500, and nothing logged carries the store's error text or a refresh
// token handle; the service logs the failure with its category and client.
func TestRefreshStoreErrorsAreRedacted(t *testing.T) {
	cases := map[string]struct {
		consumption *services.RefreshTokenConsumption
		clientId    string
		category    string
		// fail arms the store for the exchange of refresh, once rotated
		// was redeemed from it when the case redeems first.
		redeemFirst bool
		fail        func(s *faultyStore, refresh string, rotated string)
	}{
		"read": {
			consumption: new(services.RefreshTokenMarkedOnRedemption),
			clientId:    oneTimeClient,
			category:    "read",
			fail:        func(s *faultyStore, refresh string, _ string) { s.failGet[refresh] = true },
		},
		"revoke": {
			consumption: new(services.RefreshTokenMarkedOnRedemption),
			clientId:    oneTimeClient,
			category:    "revoke",
			redeemFirst: true,
			fail:        func(s *faultyStore, _ string, rotated string) { s.failGet[rotated] = true },
		},
		"store successor": {
			consumption: new(services.RefreshTokenMarkedOnRedemption),
			clientId:    oneTimeClient,
			category:    "store_successor",
			fail:        func(s *faultyStore, _ string, _ string) { s.failStore = true },
		},
		"consume redeemed": {
			consumption: new(services.RefreshTokenRemovedOnRedemption),
			clientId:    oneTimeClient,
			category:    "consume_redeemed",
			fail:        func(s *faultyStore, _ string, _ string) { s.failUpdate = true },
		},
		"update in place": {
			clientId: reuseClient,
			category: "update",
			fail:     func(s *faultyStore, _ string, _ string) { s.failUpdate = true },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := &logBuffer{}
			store := newFaultyStore()
			f := newConfiguredFixture(t, store, tc.consumption, func(p *integration_common.WicketPipeline) {
				p.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			})
			refresh := f.issue(t, tc.clientId)
			rotated := ""
			if tc.redeemFirst {
				rotated = f.redeem(t, tc.clientId, refresh)
			}
			storedBefore := len(store.storedHandles())

			store.set(func(s *faultyStore) { tc.fail(s, refresh, rotated) })
			status, body := f.exchange(t, tc.clientId, refresh)
			store.set(func(s *faultyStore) {
				s.failGet = map[string]bool{}
				s.failStore = false
				s.failUpdate = false
			})

			require.Equal(t, http.StatusInternalServerError, status, "refresh exchange: %s", body)
			require.Equal(t, "Internal Server Error\n", body)
			record := logs.String()
			leaks := append([]string{redactionSecret, "hunter2", refresh}, store.storedHandles()...)
			if rotated != "" {
				leaks = append(leaks, rotated)
			}
			for _, leaked := range leaks {
				require.NotContains(t, record, leaked, "the log carries a store error text or a handle")
				require.NotContains(t, body, leaked)
			}
			require.Contains(t, record, "hosting: endpoint handler failed")
			var serviceRecord string
			for _, line := range strings.Split(record, "\n") {
				if strings.Contains(line, "Refresh token store failed") {
					require.Empty(t, serviceRecord, "more than one service record:\n%s", record)
					serviceRecord = line
				}
			}
			for _, want := range []string{"level=ERROR", "category=" + tc.category, "clientId=" + tc.clientId, "errorType=*refreshrotation.echoingStoreError"} {
				require.Contains(t, serviceRecord, want, "service record:\n%s", record)
			}

			if tc.category == "consume_redeemed" {
				// The successor stored before the failed consumption is
				// removed again.
				successors := store.storedHandles()[storedBefore:]
				require.Len(t, successors, 1)
				_, err := store.GetRefreshToken(context.Background(), successors[0])
				require.ErrorIs(t, err, storage.ErrNotFound, "the successor was left behind")
			}
		})
	}
}
