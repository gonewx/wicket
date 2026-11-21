// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/storage"
)

// clientGrantStores holds, per store, the client ids of the records left
// in it, records every removal by client the revoker asks for and fails the
// stores the test names.
type clientGrantStores struct {
	records map[string][]string
	calls   []string
	fail    map[string]error
	filters []storage.PersistedGrantFilter
}

func newClientGrantStores(clientIds ...string) *clientGrantStores {
	s := &clientGrantStores{records: map[string][]string{}}
	for _, store := range []string{"codes", "refresh", "reference", "consents", "persisted"} {
		s.records[store] = append([]string(nil), clientIds...)
	}
	return s
}

// remove records the removal and, unless the store is to fail, removes the
// records of clientId from the store. It returns how many it removed.
func (s *clientGrantStores) remove(ctx context.Context, store, clientId string) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	s.calls = append(s.calls, store+":"+clientId)
	if err := s.fail[store]; err != nil {
		return 0, err
	}
	kept := s.records[store][:0]
	removed := 0
	for _, id := range s.records[store] {
		if id == clientId {
			removed++
			continue
		}
		kept = append(kept, id)
	}
	s.records[store] = kept
	return removed, nil
}

type clientRecordingCodeStore struct {
	storage.AuthorizationCodeStore
	*clientGrantStores
}

func (s clientRecordingCodeStore) RemoveAuthorizationCodesByClient(ctx context.Context, clientId string) (int, error) {
	return s.remove(ctx, "codes", clientId)
}

type clientRecordingRefreshStore struct {
	storage.RefreshTokenStore
	*clientGrantStores
}

func (s clientRecordingRefreshStore) RemoveRefreshTokensByClient(ctx context.Context, clientId string) (int, error) {
	return s.remove(ctx, "refresh", clientId)
}

type clientRecordingReferenceStore struct {
	storage.ReferenceTokenStore
	*clientGrantStores
}

func (s clientRecordingReferenceStore) RemoveReferenceTokensByClient(ctx context.Context, clientId string) (int, error) {
	return s.remove(ctx, "reference", clientId)
}

type clientRecordingConsentStore struct {
	storage.UserConsentStore
	*clientGrantStores
}

func (s clientRecordingConsentStore) RemoveUserConsentsByClient(ctx context.Context, clientId string) (int, error) {
	return s.remove(ctx, "consents", clientId)
}

type clientRecordingPersistedStore struct {
	storage.PersistedGrantStore
	*clientGrantStores
}

func (s clientRecordingPersistedStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	s.filters = append(s.filters, *filter)
	_, err := s.remove(ctx, "persisted", filter.ClientId)
	return err
}

func (s *clientGrantStores) revoker(logs *bytes.Buffer) *ClientGrantRevoker {
	return NewClientGrantRevoker(
		clientRecordingCodeStore{clientGrantStores: s},
		clientRecordingRefreshStore{clientGrantStores: s},
		clientRecordingReferenceStore{clientGrantStores: s},
		clientRecordingConsentStore{clientGrantStores: s},
		clientRecordingPersistedStore{clientGrantStores: s},
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
}

func allClientRemovals(clientId string) []string {
	return []string{"codes:" + clientId, "refresh:" + clientId, "reference:" + clientId, "consents:" + clientId, "persisted:" + clientId}
}

func TestClientGrantRevokerRemovesTheClientFromEveryStoreInOrder(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a", "client-b", "client-a")
	logs := &bytes.Buffer{}

	require.NoError(t, stores.revoker(logs).Revoke(context.Background(), "client-a"))

	require.Equal(t, allClientRemovals("client-a"), stores.calls)
	require.Equal(t, []storage.PersistedGrantFilter{{ClientId: "client-a"}}, stores.filters,
		"the persisted grant filter names the client and nothing else")
	for store, left := range stores.records {
		require.Equal(t, []string{"client-b"}, left, "%s keeps the records of the other client", store)
	}
	require.Contains(t, logs.String(), "level=INFO")
	require.Contains(t, logs.String(), "client_id=client-a")
	require.Contains(t, logs.String(), "authorizationCodes=2")
	require.Contains(t, logs.String(), "refreshTokens=2")
	require.Contains(t, logs.String(), "referenceTokens=2")
	require.Contains(t, logs.String(), "userConsents=2")
}

func TestClientGrantRevokerAsksEveryStoreWhenOneFails(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a", "client-b")
	failure := errors.New("refresh store unavailable: secret detail")
	stores.fail = map[string]error{"refresh": failure}
	logs := &bytes.Buffer{}

	err := stores.revoker(logs).Revoke(context.Background(), "client-a")

	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "refresh tokens")
	require.Equal(t, allClientRemovals("client-a"), stores.calls)
	require.Equal(t, []string{"client-a", "client-b"}, stores.records["refresh"], "the failing store keeps its records")
	for _, store := range []string{"codes", "reference", "consents", "persisted"} {
		require.Equal(t, []string{"client-b"}, stores.records[store], "%s is emptied of the client", store)
	}
	require.Contains(t, logs.String(), "level=ERROR")
	require.Contains(t, logs.String(), "client_id=client-a")
	require.Contains(t, logs.String(), "refresh tokens (*errors.errorString)")
	require.NotContains(t, logs.String(), "secret detail")
	require.NotContains(t, logs.String(), "level=INFO")
}

func TestClientGrantRevokerJoinsEveryFailure(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a")
	codesFailure := errors.New("codes down")
	persistedFailure := errors.New("persisted down")
	stores.fail = map[string]error{"codes": codesFailure, "persisted": persistedFailure}

	err := stores.revoker(&bytes.Buffer{}).Revoke(context.Background(), "client-a")

	require.ErrorIs(t, err, codesFailure)
	require.ErrorIs(t, err, persistedFailure)
	require.ErrorContains(t, err, "authorization codes")
	require.ErrorContains(t, err, "persisted grants")
	require.Equal(t, allClientRemovals("client-a"), stores.calls)
}

func TestClientGrantRevokerRetryRemovesWhatWasLeft(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a", "client-b")
	stores.fail = map[string]error{"reference": errors.New("reference store unavailable")}
	revoker := stores.revoker(&bytes.Buffer{})
	require.Error(t, revoker.Revoke(context.Background(), "client-a"))
	require.Equal(t, []string{"client-a", "client-b"}, stores.records["reference"])

	stores.fail = nil
	require.NoError(t, revoker.Revoke(context.Background(), "client-a"))
	for store, left := range stores.records {
		require.Equal(t, []string{"client-b"}, left, "%s holds no record of the client after the retry", store)
	}
}

func TestClientGrantRevokerIgnoresAnEmptyClientId(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a")
	logs := &bytes.Buffer{}

	require.NoError(t, stores.revoker(logs).Revoke(context.Background(), ""))

	require.Empty(t, stores.calls)
	require.Empty(t, logs.String())
}

func TestClientGrantRevokerIsNotCancelledWithTheRequest(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.NoError(t, stores.revoker(&bytes.Buffer{}).Revoke(ctx, "client-a"))

	require.Equal(t, allClientRemovals("client-a"), stores.calls)
}

func TestClientGrantRevokerSkipsTheStoresItWasNotGiven(t *testing.T) {
	t.Parallel()
	stores := newClientGrantStores("client-a")
	logs := &bytes.Buffer{}
	revoker := NewClientGrantRevoker(nil, clientRecordingRefreshStore{clientGrantStores: stores}, nil, nil, nil,
		slog.New(slog.NewTextHandler(logs, nil)))

	require.NoError(t, revoker.Revoke(context.Background(), "client-a"))

	require.Equal(t, []string{"refresh:client-a"}, stores.calls)
	require.Contains(t, logs.String(), "authorizationCodes=-1")
	require.Contains(t, logs.String(), "refreshTokens=1")
	require.Contains(t, logs.String(), "referenceTokens=-1")
	require.Contains(t, logs.String(), "userConsents=-1")
}

func TestClientGrantRevokerWithoutLoggerOrReceiver(t *testing.T) {
	t.Parallel()
	var nilRevoker *ClientGrantRevoker
	require.NoError(t, nilRevoker.Revoke(context.Background(), "client-a"))

	stores := newClientGrantStores("client-a")
	stores.fail = map[string]error{"consents": errors.New("consents down")}
	revoker := NewClientGrantRevoker(
		clientRecordingCodeStore{clientGrantStores: stores},
		clientRecordingRefreshStore{clientGrantStores: stores},
		clientRecordingReferenceStore{clientGrantStores: stores},
		clientRecordingConsentStore{clientGrantStores: stores},
		clientRecordingPersistedStore{clientGrantStores: stores},
		nil,
	)
	require.ErrorContains(t, revoker.Revoke(context.Background(), "client-a"), "user consents")
	require.Equal(t, allClientRemovals("client-a"), stores.calls)
}
