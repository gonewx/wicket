// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"bytes"
	"context"
	"errors"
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
// removals fail on demand with an echoing error, or whose reads miss. With
// missGetAfterFirst only the first read is served, as if a concurrent
// revocation removed the token right after it.
type faultyRefreshTokens struct {
	*storage_impl.RefreshTokenStore

	mu                sync.Mutex
	failGet           bool
	failRemove        bool
	missGet           bool
	missGetAfterFirst bool
	gets              int
}

func (s *faultyRefreshTokens) set(change func(*faultyRefreshTokens)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *faultyRefreshTokens) GetRefreshToken(ctx context.Context, handle string) (*storage_models.RefreshToken, error) {
	s.mu.Lock()
	s.gets++
	fail, miss := s.failGet, s.missGet || (s.missGetAfterFirst && s.gets > 1)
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

// faultyReferenceTokens is the in-memory reference token store whose reads,
// removals and subject/client batch removals fail on demand with an echoing
// error, or whose reads miss.
type faultyReferenceTokens struct {
	*storage_impl.ReferenceTokenStore

	mu            sync.Mutex
	failGet       bool
	failRemove    bool
	failRemoveAll bool
	missGet       bool
}

func (s *faultyReferenceTokens) set(change func(*faultyReferenceTokens)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *faultyReferenceTokens) GetReferenceToken(ctx context.Context, handle string) (*storage_models.Token, error) {
	s.mu.Lock()
	fail, miss := s.failGet, s.missGet
	s.mu.Unlock()
	if fail {
		return nil, &echoingRevocationStoreError{handle: handle}
	}
	if miss {
		return nil, storage.ErrNotFound
	}
	return s.ReferenceTokenStore.GetReferenceToken(ctx, handle)
}

func (s *faultyReferenceTokens) RemoveReferenceToken(ctx context.Context, handle string) error {
	s.mu.Lock()
	fail := s.failRemove
	s.mu.Unlock()
	if fail {
		return &echoingRevocationStoreError{handle: handle}
	}
	return s.ReferenceTokenStore.RemoveReferenceToken(ctx, handle)
}

func (s *faultyReferenceTokens) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	s.mu.Lock()
	fail := s.failRemoveAll
	s.mu.Unlock()
	if fail {
		return &echoingRevocationStoreError{handle: subjectId + "/" + clientId}
	}
	return s.ReferenceTokenStore.RemoveReferenceTokens(ctx, subjectId, clientId)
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

// newFaultyRevocationPipeline is newRevocationPipeline over refresh token
// and reference token stores that fail on demand, logging every record as
// text into logs. The fixture's refreshTokens and referenceTokens are the
// healthy stores underneath.
func newFaultyRevocationPipeline(t *testing.T, logs *revocationLogBuffer) (*revocationFixture, *faultyRefreshTokens, *faultyReferenceTokens) {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	referenceTokens := storage_impl.NewReferenceTokenStore()
	faultyReferences := &faultyReferenceTokens{ReferenceTokenStore: referenceTokens}
	pipeline.Root.ServerConfig().SetReferenceTokenStore(faultyReferences)
	refreshTokens := storage_impl.NewRefreshTokenStore()
	faulty := &faultyRefreshTokens{RefreshTokenStore: refreshTokens}
	pipeline.Root.ServerConfig().SetRefreshTokenStore(faulty)
	pipeline.Root.ServerConfig().SetHandleStorage(storage.HandleStorageHashed)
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
	return &revocationFixture{WicketPipeline: pipeline, referenceTokens: referenceTokens, refreshTokens: refreshTokens}, faulty, faultyReferences
}

// requireRevocationStoreFailure checks that a revocation answer and the logs
// of a failed store call are redacted: the fixed 500, no store error text,
// submitted value or any of leaked, and exactly one store failure record of
// the given category for clientA.
func requireRevocationStoreFailure(t *testing.T, answer revocationAnswer, logs *revocationLogBuffer, submitted string, category string, leaked ...string) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, answer.status, "revocation: %s", answer.body)
	require.Equal(t, "Internal Server Error\n", answer.body)
	record := logs.String()
	for _, leaked := range append([]string{revocationStoreSecret, "hunter2", submitted,
		storage.HandleKey(storage.HandleKindRefreshToken, submitted), storage.HandleKey(storage.HandleKindReferenceToken, submitted)}, leaked...) {
		require.NotContains(t, record, leaked, "the log carries a store error text or a submitted value")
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
	for _, want := range []string{"level=ERROR", "category=" + category, "clientId=" + clientA, "errorType=*revocation.echoingRevocationStoreError"} {
		require.Contains(t, storeRecord, want, "store failure record:\n%s", record)
	}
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
			pipeline, store, _ := newFaultyRevocationPipeline(t, logs)
			tokens := issueTokens(t, pipeline, clientA)
			handle := pipeline.storeRefreshTokenUnder(t, tokens.refresh, tc.handle)

			store.set(tc.fail)
			answer := revokeAs(t, pipeline, clientA, handle, tc.hint)
			store.set(func(s *faultyRefreshTokens) { s.failGet, s.failRemove = false, false })

			requireRevocationStoreFailure(t, answer, logs, handle, tc.category)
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
			pipeline, store, _ := newFaultyRevocationPipeline(t, logs)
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

// A reference token store failure at the revocation endpoint is answered
// with the fixed 500 as well, and neither the response nor the log carries
// the store's error text, the submitted value (which may be a refresh token
// handle looked up in the reference token store first) or the subject/client
// key a batch removal echoes (the bare subject id is not checked: it is "1");
// the generator logs the failure once with its revoke_reference_* category
// and the requesting client, and the token whose revocation failed stays
// stored.
func TestRevocationReferenceStoreErrorsAreRedacted(t *testing.T) {
	type stores struct {
		refresh   *faultyRefreshTokens
		reference *faultyReferenceTokens
	}
	refreshHandle := func(handle string) func(*testing.T, *revocationFixture, tokenPair) string {
		return func(t *testing.T, pipeline *revocationFixture, tokens tokenPair) string {
			return pipeline.storeRefreshTokenUnder(t, tokens.refresh, handle)
		}
	}
	referenceHandle := func(_ *testing.T, _ *revocationFixture, tokens tokenPair) string { return tokens.reference }
	refreshStored := func(t *testing.T, pipeline *revocationFixture, handle string) bool {
		return pipeline.refreshTokenStored(t, handle)
	}
	referenceStored := func(t *testing.T, pipeline *revocationFixture, handle string) bool {
		_, err := pipeline.referenceTokens.GetReferenceToken(context.Background(), storage.HandleKey(storage.HandleKindReferenceToken, handle))
		if errors.Is(err, storage.ErrNotFound) {
			return false
		}
		require.NoError(t, err)
		return true
	}
	cases := map[string]struct {
		handle   func(*testing.T, *revocationFixture, tokenPair) string
		hint     string
		category string
		fail     func(stores)
		stored   func(*testing.T, *revocationFixture, string) bool
		leaked   []string
	}{
		"read of a refresh handle without hint": {
			handle:   refreshHandle("host-written-refresh-reference-read"),
			category: "revoke_reference_read",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failGet = true }) },
			stored:   refreshStored,
		},
		"read of a refresh handle with access_token hint": {
			handle:   refreshHandle("host-written-refresh-reference-read-hinted"),
			hint:     wicket.TokenTypeHintsAccessToken,
			category: "revoke_reference_read",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failGet = true }) },
			stored:   refreshStored,
		},
		// The handler's lookup of a dotted handle finds the refresh token,
		// which is then gone when the generator reads it (a concurrent
		// revocation), so the generator falls back to the reference token
		// store with the dotted handle.
		"read of a dotted refresh handle without hint": {
			handle:   refreshHandle("host.written.refresh.reference-read"),
			category: "revoke_reference_read",
			fail: func(s stores) {
				s.refresh.set(func(r *faultyRefreshTokens) { r.missGetAfterFirst, r.gets = true, 0 })
				s.reference.set(func(r *faultyReferenceTokens) { r.failGet = true })
			},
			stored: refreshStored,
		},
		"read with access_token hint": {
			handle:   referenceHandle,
			hint:     wicket.TokenTypeHintsAccessToken,
			category: "revoke_reference_read",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failGet = true }) },
			stored:   referenceStored,
		},
		"read after a refresh_token hint miss": {
			handle:   referenceHandle,
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_reference_read",
			fail: func(s stores) {
				s.refresh.set(func(r *faultyRefreshTokens) { r.missGet = true })
				s.reference.set(func(r *faultyReferenceTokens) { r.failGet = true })
			},
			stored: referenceStored,
		},
		"remove": {
			handle:   referenceHandle,
			hint:     wicket.TokenTypeHintsAccessToken,
			category: "revoke_reference_remove",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failRemove = true }) },
			stored:   referenceStored,
		},
		"remove all": {
			handle:   refreshHandle("host-written-refresh-remove-all"),
			hint:     wicket.TokenTypeHintsRefreshToken,
			category: "revoke_reference_remove_all",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failRemoveAll = true }) },
			stored:   refreshStored,
			leaked:   []string{"1/" + clientA},
		},
		"dotted remove all": {
			handle:   refreshHandle("host.written.refresh.remove-all"),
			category: "revoke_reference_remove_all",
			fail:     func(s stores) { s.reference.set(func(r *faultyReferenceTokens) { r.failRemoveAll = true }) },
			stored:   refreshStored,
			leaked:   []string{"1/" + clientA},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := &revocationLogBuffer{}
			pipeline, refresh, reference := newFaultyRevocationPipeline(t, logs)
			tokens := issueTokens(t, pipeline, clientA)
			handle := tc.handle(t, pipeline, tokens)

			tc.fail(stores{refresh: refresh, reference: reference})
			answer := revokeAs(t, pipeline, clientA, handle, tc.hint)
			refresh.set(func(s *faultyRefreshTokens) { s.missGet, s.missGetAfterFirst = false, false })
			reference.set(func(s *faultyReferenceTokens) { s.failGet, s.failRemove, s.failRemoveAll = false, false, false })

			requireRevocationStoreFailure(t, answer, logs, handle, tc.category, tc.leaked...)
			require.True(t, tc.stored(t, pipeline, handle), "the token must stay stored after a failed revocation")
		})
	}
}

// A miss of the reference token store is answered as before, and is not
// recorded as a store failure.
func TestRevocationReferenceStoreMissIsNotAFailure(t *testing.T) {
	for name, hint := range map[string]string{"without hint": "", "with access_token hint": wicket.TokenTypeHintsAccessToken} {
		t.Run(name, func(t *testing.T) {
			logs := &revocationLogBuffer{}
			pipeline, _, reference := newFaultyRevocationPipeline(t, logs)
			tokens := issueTokens(t, pipeline, clientA)

			reference.set(func(s *faultyReferenceTokens) { s.missGet = true })
			requireRevocationOk(t, revokeAs(t, pipeline, clientA, tokens.reference, hint))
			reference.set(func(s *faultyReferenceTokens) { s.missGet = false })

			require.NotContains(t, logs.String(), "Refresh token store failed")
			require.True(t, introspectActive(t, pipeline, tokens.reference), "a missed reference token must stay active")
		})
	}
}
