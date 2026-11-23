// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

// revocationStoreSecret stands for what a store may put in its own error
// text: its connection details.
const revocationStoreSecret = "dsn=postgres://user:hunter2@db/refresh"

// echoingRevocationStoreError is a store error echoing the handle it was
// given and the store's connection details.
type echoingRevocationStoreError struct{ handle string }

func (e *echoingRevocationStoreError) Error() string {
	return "refresh token store: " + revocationStoreSecret + " handle=" + e.handle
}

// faultyRefreshTokens is the in-memory refresh token store whose reads and
// removals fail on demand with an echoing error, or whose reads miss.
type faultyRefreshTokens struct {
	*storage_impl.RefreshTokenStore

	mu         sync.Mutex
	failGet    bool
	failRemove bool
	missGet    bool
}

func (s *faultyRefreshTokens) set(change func(*faultyRefreshTokens)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *faultyRefreshTokens) GetRefreshToken(ctx context.Context, handle string) (*storage_models.RefreshToken, error) {
	s.mu.Lock()
	fail, miss := s.failGet, s.missGet
	s.mu.Unlock()
	if fail {
		return nil, &echoingRevocationStoreError{handle: handle}
	}
	if miss {
		return nil, storage.ErrNotFound
	}
	return s.RefreshTokenStore.GetRefreshToken(ctx, handle)
}

func (s *faultyRefreshTokens) RemoveRefreshToken(ctx context.Context, handle string) error {
	s.mu.Lock()
	fail := s.failRemove
	s.mu.Unlock()
	if fail {
		return &echoingRevocationStoreError{handle: handle}
	}
	return s.RefreshTokenStore.RemoveRefreshToken(ctx, handle)
}

// revocationLogBuffer is a bytes.Buffer safe for the server's concurrent
// writes.
type revocationLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *revocationLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *revocationLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newFaultyRevocationPipeline is newRevocationPipeline over a refresh token
// store that fails on demand, logging every record as text into logs. The
// fixture's refreshTokens is the healthy store underneath; the reference
// token store stays healthy.
func newFaultyRevocationPipeline(t *testing.T, logs *revocationLogBuffer) (*revocationFixture, *faultyRefreshTokens) {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	referenceTokens := storage_impl.NewReferenceTokenStore()
	pipeline.Root.ServerConfig().SetReferenceTokenStore(referenceTokens)
	refreshTokens := storage_impl.NewRefreshTokenStore()
	faulty := &faultyRefreshTokens{RefreshTokenStore: refreshTokens}
	pipeline.Root.ServerConfig().SetRefreshTokenStore(faulty)
	pipeline.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	pipeline.Clients = append(pipeline.Clients, revocationClient(clientA), revocationClient(clientB))

	resource := storage_models.NewApiResource()
	resource.Name = "api1"
	apiSecret := storage_models.NewSecret()
	apiSecret.Value = utils.Sha256(secret)
	resource.ApiSecrets = []*storage_models.Secret{apiSecret}
	resource.Scopes = []string{"api1"}
	pipeline.ApiResources = append(pipeline.ApiResources, resource)

	scope := storage_models.NewApiScope()
	scope.Name = "api1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)

	user := test.NewTestUser()
	user.SubjectId = "1"
	user.Username = "bob"
	user.Password = "bob"
	pipeline.Users = append(pipeline.Users, user)

	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)
	return &revocationFixture{WicketPipeline: pipeline, referenceTokens: referenceTokens, refreshTokens: refreshTokens}, faulty
}

// A refresh token store failure at the revocation endpoint is answered with
// the fixed 500, and neither the response nor the log carries the store's
// error text or the handle; the failing layer logs the failure once with
// its category and the requesting client.
func TestRevocationRefreshStoreErrorsAreRedacted(t *testing.T) {
	cases := map[string]struct {
		handle   string
		hint     string
		category string
		fail     func(*faultyRefreshTokens)
	}{
		"dotted lookup without hint": {
			handle:   "host.written.refresh.lookup",
			category: "revoke_lookup",
			fail:     func(s *faultyRefreshTokens) { s.failGet = true },
		},
		"dotted lookup with refresh_token hint": {
			handle:   "host.written.refresh.lookup-hinted",
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_lookup",
			fail:     func(s *faultyRefreshTokens) { s.failGet = true },
		},
		"read": {
			handle:   "host-written-refresh-read",
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_read",
			fail:     func(s *faultyRefreshTokens) { s.failGet = true },
		},
		"dotted remove": {
			handle:   "host.written.refresh.remove",
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_remove",
			fail:     func(s *faultyRefreshTokens) { s.failRemove = true },
		},
		"remove": {
			handle:   "host-written-refresh-remove",
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_remove",
			fail:     func(s *faultyRefreshTokens) { s.failRemove = true },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := &revocationLogBuffer{}
			pipeline, store := newFaultyRevocationPipeline(t, logs)
			tokens := issueTokens(t, pipeline, clientA)
			handle := pipeline.storeRefreshTokenUnder(t, tokens.refresh, tc.handle)

			store.set(tc.fail)
			answer := revokeAs(t, pipeline, clientA, handle, tc.hint)
			store.set(func(s *faultyRefreshTokens) { s.failGet, s.failRemove = false, false })

			require.Equal(t, http.StatusInternalServerError, answer.status, "revocation: %s", answer.body)
			require.Equal(t, "Internal Server Error\n", answer.body)
			record := logs.String()
			for _, leaked := range []string{revocationStoreSecret, "hunter2", handle} {
				require.NotContains(t, record, leaked, "the log carries a store error text or a handle")
				require.NotContains(t, answer.body, leaked)
			}
			require.Contains(t, record, "hosting: endpoint handler failed")
			var storeRecord string
			for _, line := range strings.Split(record, "\n") {
				if strings.Contains(line, "Refresh token store failed") {
					require.Empty(t, storeRecord, "more than one store failure record:\n%s", record)
					storeRecord = line
				}
			}
			for _, want := range []string{"level=ERROR", "category=" + tc.category, "clientId=" + clientA, "errorType=*revocation.echoingRevocationStoreError"} {
				require.Contains(t, storeRecord, want, "store failure record:\n%s", record)
			}
			require.True(t, pipeline.refreshTokenStored(t, handle), "the refresh token must stay stored after a failed revocation")
		})
	}
}

// A miss of the refresh token store is answered as before, and is not
// recorded as a store failure.
func TestRevocationRefreshStoreMissIsNotAFailure(t *testing.T) {
	cases := map[string]struct {
		handle string
		hint   string
		answer func(t *testing.T, answer revocationAnswer)
	}{
		"dotted": {
			handle: "host.written.refresh.miss",
			hint:   wicket.TokenTypeHintsRefreshToken,
			answer: func(t *testing.T, answer revocationAnswer) {
				requireRevocationError(t, answer, http.StatusBadRequest, "unsupported_token_type")
			},
		},
		"undotted": {
			handle: "host-written-refresh-miss",
			hint:   wicket.TokenTypeHintsRefreshToken,
			answer: requireRevocationOk,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := &revocationLogBuffer{}
			pipeline, store := newFaultyRevocationPipeline(t, logs)
			tokens := issueTokens(t, pipeline, clientA)
			handle := pipeline.storeRefreshTokenUnder(t, tokens.refresh, tc.handle)

			store.set(func(s *faultyRefreshTokens) { s.missGet = true })
			tc.answer(t, revokeAs(t, pipeline, clientA, handle, tc.hint))
			store.set(func(s *faultyRefreshTokens) { s.missGet = false })

			require.NotContains(t, logs.String(), "Refresh token store failed")
			require.True(t, pipeline.refreshTokenStored(t, handle))
		})
	}
}
