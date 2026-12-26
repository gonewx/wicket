// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlestorage

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// table is what the stores below share: a lock that lets a migration move a
// record in one atomic step, and a log of the keys and records written.
type table struct {
	// moving is held for reading by every store call and for writing by the
	// move of a record.
	moving sync.RWMutex

	mu      sync.Mutex
	keys    []string
	records []string
	// before, when set, runs before each call by key.
	before func(key string)
}

func (t *table) enter(key string) func() {
	t.mu.Lock()
	before := t.before
	t.mu.Unlock()
	if before != nil {
		before(key)
	}
	t.moving.RLock()
	return t.moving.RUnlock
}

func (t *table) setBefore(before func(key string)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.before = before
}

func (t *table) wrote(record any, keys ...string) {
	data, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys = append(t.keys, keys...)
	t.records = append(t.records, string(data))
}

func (t *table) written() (keys, records []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.keys...), append([]string(nil), t.records...)
}

type codeTable struct {
	*storage_impl.AuthorizationCodeStore
	table
}

func (s *codeTable) StoreAuthorizationCode(ctx context.Context, key string, code *storage_models.AuthorizationCode) error {
	defer s.enter(key)()
	s.wrote(code, key)
	return s.AuthorizationCodeStore.StoreAuthorizationCode(ctx, key, code)
}

func (s *codeTable) GetAuthorizationCode(ctx context.Context, key string) (*storage_models.AuthorizationCode, error) {
	defer s.enter(key)()
	return s.AuthorizationCodeStore.GetAuthorizationCode(ctx, key)
}

func (s *codeTable) TakeAuthorizationCode(ctx context.Context, key string) (*storage_models.AuthorizationCode, error) {
	defer s.enter(key)()
	return s.AuthorizationCodeStore.TakeAuthorizationCode(ctx, key)
}

func (s *codeTable) RemoveAuthorizationCode(ctx context.Context, key string) error {
	defer s.enter(key)()
	return s.AuthorizationCodeStore.RemoveAuthorizationCode(ctx, key)
}

func (s *codeTable) migrate(handle string) {
	s.moving.Lock()
	defer s.moving.Unlock()
	if code, err := s.AuthorizationCodeStore.TakeAuthorizationCode(context.Background(), handle); err == nil {
		must(s.AuthorizationCodeStore.StoreAuthorizationCode(context.Background(), storage.HandleKey(storage.HandleKindAuthorizationCode, handle), code))
	}
}

type refreshTable struct {
	*storage_impl.RefreshTokenStore
	table
	// updated, when set, runs after an update that succeeded and decides what
	// the store answers.
	updated func(key string, token *storage_models.RefreshToken) error
}

func (s *refreshTable) StoreRefreshToken(ctx context.Context, key string, token *storage_models.RefreshToken) error {
	defer s.enter(key)()
	s.wrote(token, key)
	return s.RefreshTokenStore.StoreRefreshToken(ctx, key, token)
}

func (s *refreshTable) GetRefreshToken(ctx context.Context, key string) (*storage_models.RefreshToken, error) {
	defer s.enter(key)()
	return s.RefreshTokenStore.GetRefreshToken(ctx, key)
}

func (s *refreshTable) UpdateRefreshToken(ctx context.Context, key string, token *storage_models.RefreshToken, expectedVersion int) error {
	leave := s.enter(key)
	s.wrote(token, key)
	err := s.RefreshTokenStore.UpdateRefreshToken(ctx, key, token, expectedVersion)
	leave()
	if err == nil && s.updated != nil {
		return s.updated(key, token)
	}
	return err
}

func (s *refreshTable) RemoveRefreshToken(ctx context.Context, key string) error {
	defer s.enter(key)()
	return s.RefreshTokenStore.RemoveRefreshToken(ctx, key)
}

// migrate moves the record of handle to its hashed key and, when link is set,
// rewrites its link as well.
func (s *refreshTable) migrate(handle string, link bool) {
	s.moving.Lock()
	defer s.moving.Unlock()
	ctx := context.Background()
	token, err := s.RefreshTokenStore.GetRefreshToken(ctx, handle)
	if err != nil {
		return
	}
	version := token.Version
	if link && token.RotatedTo != "" && !storage.IsHandleKey(token.RotatedTo) {
		token.RotatedTo = storage.HandleKey(storage.HandleKindRefreshToken, token.RotatedTo)
	}
	key := storage.HandleKey(storage.HandleKindRefreshToken, handle)
	must(s.RefreshTokenStore.RemoveRefreshToken(ctx, handle))
	must(s.RefreshTokenStore.StoreRefreshToken(ctx, key, token))
	// The move keeps the version.
	for token.Version < version {
		must(s.RefreshTokenStore.UpdateRefreshToken(ctx, key, token, token.Version))
	}
}

// record reads the refresh token of handle under either key.
func (s *refreshTable) record(t *testing.T, handle string) *storage_models.RefreshToken {
	t.Helper()
	token, err := s.RefreshTokenStore.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, handle))
	if err != nil {
		token, err = s.RefreshTokenStore.GetRefreshToken(context.Background(), handle)
	}
	require.NoError(t, err)
	return token
}

type referenceTable struct {
	*storage_impl.ReferenceTokenStore
	table
}

func (s *referenceTable) StoreReferenceToken(ctx context.Context, key string, token *storage_models.Token) error {
	defer s.enter(key)()
	s.wrote(token, key)
	return s.ReferenceTokenStore.StoreReferenceToken(ctx, key, token)
}

func (s *referenceTable) GetReferenceToken(ctx context.Context, key string) (*storage_models.Token, error) {
	defer s.enter(key)()
	return s.ReferenceTokenStore.GetReferenceToken(ctx, key)
}

func (s *referenceTable) RemoveReferenceToken(ctx context.Context, key string) error {
	defer s.enter(key)()
	return s.ReferenceTokenStore.RemoveReferenceToken(ctx, key)
}

func (s *referenceTable) migrate(handle string) {
	s.moving.Lock()
	defer s.moving.Unlock()
	if token, err := s.ReferenceTokenStore.GetReferenceToken(context.Background(), handle); err == nil {
		must(s.ReferenceTokenStore.RemoveReferenceToken(context.Background(), handle))
		must(s.ReferenceTokenStore.StoreReferenceToken(context.Background(), storage.HandleKey(storage.HandleKindReferenceToken, handle), token))
	}
}

type deviceTable struct {
	*storage_memory.MemoryDeviceFlowStore
	table
}

func (s *deviceTable) StoreDeviceAuthorization(ctx context.Context, deviceKey, userKey string, data *storage_models.DeviceCode) error {
	defer s.enter(deviceKey)()
	s.wrote(data, deviceKey, userKey)
	return s.MemoryDeviceFlowStore.StoreDeviceAuthorization(ctx, deviceKey, userKey, data)
}

func (s *deviceTable) FindByDeviceCode(ctx context.Context, key string) (*storage_models.DeviceCode, error) {
	defer s.enter(key)()
	return s.MemoryDeviceFlowStore.FindByDeviceCode(ctx, key)
}

func (s *deviceTable) FindByUserCode(ctx context.Context, key string) (*storage_models.DeviceCode, error) {
	defer s.enter(key)()
	return s.MemoryDeviceFlowStore.FindByUserCode(ctx, key)
}

func (s *deviceTable) UpdateByUserCode(ctx context.Context, key string, data *storage_models.DeviceCode, expectedVersion int) error {
	defer s.enter(key)()
	s.wrote(data, key)
	return s.MemoryDeviceFlowStore.UpdateByUserCode(ctx, key, data, expectedVersion)
}

func (s *deviceTable) TakeByDeviceCode(ctx context.Context, key string) (*storage_models.DeviceCode, error) {
	defer s.enter(key)()
	return s.MemoryDeviceFlowStore.TakeByDeviceCode(ctx, key)
}

func (s *deviceTable) RemoveByDeviceCode(ctx context.Context, key string) error {
	defer s.enter(key)()
	return s.MemoryDeviceFlowStore.RemoveByDeviceCode(ctx, key)
}

func (s *deviceTable) migrate(deviceCode, userCode string) {
	s.moving.Lock()
	defer s.moving.Unlock()
	ctx := context.Background()
	taken, err := s.MemoryDeviceFlowStore.TakeByDeviceCode(ctx, deviceCode)
	if err != nil {
		return
	}
	data := *taken
	version, userKey := data.Version, storage.HandleKey(storage.HandleKindUserCode, userCode)
	must(s.MemoryDeviceFlowStore.StoreDeviceAuthorization(ctx, storage.HandleKey(storage.HandleKindDeviceCode, deviceCode), userKey, &data))
	for data.Version < version {
		must(s.MemoryDeviceFlowStore.UpdateByUserCode(ctx, userKey, &data, data.Version))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// tables are the four stores, shared by the servers of a test.
type tables struct {
	codes     *codeTable
	refresh   *refreshTable
	reference *referenceTable
	devices   *deviceTable
}

func newTables() *tables {
	return &tables{
		codes:     &codeTable{AuthorizationCodeStore: storage_impl.NewAuthorizationCodeStore()},
		refresh:   &refreshTable{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
		reference: &referenceTable{ReferenceTokenStore: storage_impl.NewReferenceTokenStore()},
		devices:   &deviceTable{MemoryDeviceFlowStore: storage_memory.NewMemoryDeviceFlowStore()},
	}
}

// migrate moves the records of g to their hashed keys.
func (s *tables) migrate(g grants) {
	s.codes.migrate(g.code)
	s.refresh.migrate(g.refresh, true)
	s.reference.migrate(g.access)
	s.devices.migrate(g.deviceCode, g.userCode)
}

// requireNoHandle checks that nothing written to the stores holds a handle,
// and that every record was written under a hashed key.
func (s *tables) requireNoHandle(t *testing.T, handles ...string) {
	t.Helper()
	for name, table := range map[string]*table{
		"codes": &s.codes.table, "refresh tokens": &s.refresh.table, "reference tokens": &s.reference.table, "device codes": &s.devices.table,
	} {
		keys, records := table.written()
		require.NotEmpty(t, keys, name)
		for _, key := range keys {
			require.True(t, storage.IsHandleKey(key), "%s: a record was written under %q", name, key)
		}
		everything := strings.Join(records, "\n")
		for _, handle := range handles {
			require.NotEmpty(t, handle)
			require.NotContains(t, everything, handle, "%s: a record holds a handle", name)
		}
	}
}
