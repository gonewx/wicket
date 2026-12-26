// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlekey

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// table is the record table of a store that can move a record to another key
// in one atomic step, as a migration does.
type table struct {
	mu   sync.Mutex
	rows map[string]int // key -> version
	// calls are the keys the store was called with, in order.
	calls []string
	// before, when set, runs before the n-th call, counted from 0.
	before func(n int)
	// failAt is the call that fails with errStore, or -1.
	failAt int
	// silent has a miss answered with neither a record nor an error.
	silent bool
}

var errStore = errors.New("the store is unavailable")

// newTable returns a table holding a record of version 1 under each key.
func newTable(keys ...string) *table {
	t := &table{rows: map[string]int{}, failAt: -1}
	for _, key := range keys {
		t.rows[key] = 1
	}
	return t
}

// call runs one store call for key; act runs under the lock.
func (t *table) call(key string, act func() error) error {
	t.mu.Lock()
	n := len(t.calls)
	t.calls = append(t.calls, key)
	before := t.before
	t.mu.Unlock()
	if before != nil {
		before(n)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if n == t.failAt {
		return errStore
	}
	return act()
}

func (t *table) insert(key string) error {
	return t.call(key, func() error {
		if _, ok := t.rows[key]; ok {
			return storage.ErrDuplicateHandle
		}
		t.rows[key] = 1
		return nil
	})
}

// find returns the version of the record under key, or 0 for a silent miss.
func (t *table) find(key string, take bool) (version int, err error) {
	err = t.call(key, func() error {
		found, ok := t.rows[key]
		if !ok && t.silent {
			return nil
		}
		if !ok {
			return storage.ErrNotFound
		}
		version = found
		if take {
			delete(t.rows, key)
		}
		return nil
	})
	return version, err
}

func (t *table) update(key string, expected int) error {
	return t.call(key, func() error {
		found, ok := t.rows[key]
		if !ok {
			return storage.ErrNotFound
		}
		if found != expected {
			return storage.ErrVersionConflict
		}
		t.rows[key]++
		return nil
	})
}

func (t *table) remove(key string) error {
	return t.call(key, func() error {
		delete(t.rows, key)
		return nil
	})
}

// migrate moves the record of handle to its hashed key.
func (t *table) migrate(kind storage.HandleKind, handle string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if version, ok := t.rows[handle]; ok {
		delete(t.rows, handle)
		t.rows[storage.HandleKey(kind, handle)] = version
	}
}

func (t *table) keys() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var keys []string
	for key := range t.rows {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (t *table) called() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.calls)
}

// orNil returns record unless the call failed or missed silently.
func orNil[T any](version int, err error, record *T) (*T, error) {
	if err != nil || version == 0 {
		return nil, err
	}
	return record, nil
}

type fakeCodes struct {
	storage.AuthorizationCodeStore
	*table
}

func (s fakeCodes) StoreAuthorizationCode(_ context.Context, key string, _ *models.AuthorizationCode) error {
	return s.insert(key)
}

func (s fakeCodes) GetAuthorizationCode(_ context.Context, key string) (*models.AuthorizationCode, error) {
	version, err := s.find(key, false)
	return orNil(version, err, &models.AuthorizationCode{})
}

func (s fakeCodes) TakeAuthorizationCode(_ context.Context, key string) (*models.AuthorizationCode, error) {
	version, err := s.find(key, true)
	return orNil(version, err, &models.AuthorizationCode{})
}

func (s fakeCodes) RemoveAuthorizationCode(_ context.Context, key string) error { return s.remove(key) }

type fakeRefreshTokens struct {
	storage.RefreshTokenStore
	*table
}

func (s fakeRefreshTokens) StoreRefreshToken(_ context.Context, key string, _ *models.RefreshToken) error {
	return s.insert(key)
}

func (s fakeRefreshTokens) GetRefreshToken(_ context.Context, key string) (*models.RefreshToken, error) {
	version, err := s.find(key, false)
	return orNil(version, err, &models.RefreshToken{Version: version})
}

func (s fakeRefreshTokens) UpdateRefreshToken(_ context.Context, key string, _ *models.RefreshToken, expected int) error {
	return s.update(key, expected)
}

func (s fakeRefreshTokens) RemoveRefreshToken(_ context.Context, key string) error {
	return s.remove(key)
}

type fakeReferenceTokens struct {
	storage.ReferenceTokenStore
	*table
}

func (s fakeReferenceTokens) StoreReferenceToken(_ context.Context, key string, _ *models.Token) error {
	return s.insert(key)
}

func (s fakeReferenceTokens) GetReferenceToken(_ context.Context, key string) (*models.Token, error) {
	version, err := s.find(key, false)
	return orNil(version, err, &models.Token{})
}

func (s fakeReferenceTokens) RemoveReferenceToken(_ context.Context, key string) error {
	return s.remove(key)
}

// fakeDevices keeps its records under the user code when byUser is set and
// under the device code otherwise; the other code is ignored.
type fakeDevices struct {
	storage.DeviceFlowStore
	*table
	byUser bool
}

func (s fakeDevices) StoreDeviceAuthorization(_ context.Context, deviceKey string, userKey string, _ *models.DeviceCode) error {
	if s.byUser {
		return s.insert(userKey)
	}
	return s.insert(deviceKey)
}

func (s fakeDevices) device(key string, take bool) (*models.DeviceCode, error) {
	version, err := s.find(key, take)
	return orNil(version, err, &models.DeviceCode{Version: version})
}

func (s fakeDevices) FindByUserCode(_ context.Context, key string) (*models.DeviceCode, error) {
	return s.device(key, false)
}

func (s fakeDevices) FindByDeviceCode(_ context.Context, key string) (*models.DeviceCode, error) {
	return s.device(key, false)
}

func (s fakeDevices) UpdateByUserCode(_ context.Context, key string, _ *models.DeviceCode, expected int) error {
	return s.update(key, expected)
}

func (s fakeDevices) TakeByDeviceCode(_ context.Context, key string) (*models.DeviceCode, error) {
	return s.device(key, true)
}

func (s fakeDevices) RemoveByDeviceCode(_ context.Context, key string) error { return s.remove(key) }

// operations are what a decorated store does with one handle.
type operations struct {
	store func(handle string) error
	// remove is nil when the port removes nothing by this kind of handle.
	remove func(handle string) error
	// lookups are the operations that need the record: read, update, take.
	lookups map[string]func(handle string) error
}

func keysIn(mode storage.HandleStorage) Keys {
	return Keys{Storage: func() storage.HandleStorage { return mode }}
}

// answered turns the answer of a read or a take into one error.
func answered[T any](record *T, err error) error {
	if err == nil && record == nil {
		return errors.New("neither a record nor an error")
	}
	return err
}

// kinds decorates a table as the store of each kind of handle.
var kinds = map[storage.HandleKind]func(*table, Keys) operations{
	storage.HandleKindAuthorizationCode: func(rows *table, keys Keys) operations {
		s, ctx := NewAuthorizationCodeStore(fakeCodes{table: rows}, keys), context.Background()
		return operations{
			store:  func(handle string) error { return s.StoreAuthorizationCode(ctx, handle, nil) },
			remove: func(handle string) error { return s.RemoveAuthorizationCode(ctx, handle) },
			lookups: map[string]func(string) error{
				"read": func(handle string) error { return answered(s.GetAuthorizationCode(ctx, handle)) },
				"take": func(handle string) error { return answered(s.TakeAuthorizationCode(ctx, handle)) },
			},
		}
	},
	storage.HandleKindRefreshToken: func(rows *table, keys Keys) operations {
		s, ctx := NewRefreshTokenStore(fakeRefreshTokens{table: rows}, keys), context.Background()
		return operations{
			store:  func(handle string) error { return s.StoreRefreshToken(ctx, handle, nil) },
			remove: func(handle string) error { return s.RemoveRefreshToken(ctx, handle) },
			lookups: map[string]func(string) error{
				"read":   func(handle string) error { return answered(s.GetRefreshToken(ctx, handle)) },
				"update": func(handle string) error { return s.UpdateRefreshToken(ctx, handle, nil, 1) },
			},
		}
	},
	storage.HandleKindReferenceToken: func(rows *table, keys Keys) operations {
		s, ctx := NewReferenceTokenStore(fakeReferenceTokens{table: rows}, keys), context.Background()
		return operations{
			store:  func(handle string) error { return s.StoreReferenceToken(ctx, handle, nil) },
			remove: func(handle string) error { return s.RemoveReferenceToken(ctx, handle) },
			lookups: map[string]func(string) error{
				"read": func(handle string) error { return answered(s.GetReferenceToken(ctx, handle)) },
			},
		}
	},
	storage.HandleKindDeviceCode: func(rows *table, keys Keys) operations {
		s, ctx := NewDeviceFlowStore(fakeDevices{table: rows}, keys), context.Background()
		return operations{
			store:  func(handle string) error { return s.StoreDeviceAuthorization(ctx, handle, "user", nil) },
			remove: func(handle string) error { return s.RemoveByDeviceCode(ctx, handle) },
			lookups: map[string]func(string) error{
				"read": func(handle string) error { return answered(s.FindByDeviceCode(ctx, handle)) },
				"take": func(handle string) error { return answered(s.TakeByDeviceCode(ctx, handle)) },
			},
		}
	},
	storage.HandleKindUserCode: func(rows *table, keys Keys) operations {
		s, ctx := NewDeviceFlowStore(fakeDevices{table: rows, byUser: true}, keys), context.Background()
		return operations{
			store: func(handle string) error { return s.StoreDeviceAuthorization(ctx, "device", handle, nil) },
			lookups: map[string]func(string) error{
				"read":   func(handle string) error { return answered(s.FindByUserCode(ctx, handle)) },
				"update": func(handle string) error { return s.UpdateByUserCode(ctx, handle, nil, 1) },
			},
		}
	},
}

var allModes = []storage.HandleStorage{storage.HandleStorageHashed, storage.HandleStorageRaw, storage.HandleStorageHashedOnly}

// bothForms are the modes that find hashed and unhashed records.
var bothForms = []storage.HandleStorage{storage.HandleStorageHashed, storage.HandleStorageRaw}

func modeName(mode storage.HandleStorage) string {
	return map[storage.HandleStorage]string{
		storage.HandleStorageHashed: "hashed", storage.HandleStorageRaw: "raw", storage.HandleStorageHashedOnly: "hashed only",
	}[mode]
}

// forEach runs run for every kind of handle in each of the modes.
func forEach(t *testing.T, modes []storage.HandleStorage, run func(*testing.T, storage.HandleKind, storage.HandleStorage, func(*table) operations)) {
	t.Helper()
	for _, mode := range modes {
		for kind, decorate := range kinds {
			t.Run(modeName(mode)+"/"+string(kind), func(t *testing.T) {
				t.Parallel()
				run(t, kind, mode, func(rows *table) operations { return decorate(rows, keysIn(mode)) })
			})
		}
	}
}
