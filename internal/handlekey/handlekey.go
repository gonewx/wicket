// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package handlekey keeps the handles of authorization codes, refresh tokens,
// reference tokens, device codes and user codes away from the stores: its
// decorators call a store with the key of a handle (see storage.HandleKey) in
// place of the handle. The removals by user, session or client and the removal
// of expired records pass through unchanged.
//
// While records of earlier versions may exist, a lookup also tries the handle
// itself. Records move in one direction only, from the handle to its hash, and
// in one atomic step each. A lookup that starts at the hash therefore ends
// there again, and a removal starts at the handle: a record that moves between
// two calls is met by the later one.
package handlekey

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// userCodeKeyInfo is the HKDF info of the key user codes are hashed with. It
// is apart from the purposes of the data protection providers.
const userCodeKeyInfo = "wicket.handle.v1:user_code"

// Keys tells the decorators how to derive the keys of handles. Its functions
// are called on every use, because the host declares its choices after the
// container is built.
type Keys struct {
	// Storage returns the declared handle storage.
	Storage func() storage.HandleStorage
	// UserCodeKey returns the key user codes are hashed with, or nil for a
	// hash without a key. The function itself may be nil.
	UserCodeKey func() []byte
	// FoundUnhashed is told that a record was found under its handle although
	// new ones are stored under a hash. It may be nil.
	FoundUnhashed func(kind storage.HandleKind)
}

// UserCodeKey derives the key user codes are hashed with from the data
// protection key of the host.
func UserCodeKey(dataProtectionKey []byte) []byte {
	key, err := hkdf.Key(sha256.New, dataProtectionKey, nil, userCodeKeyInfo, sha256.Size)
	if err != nil {
		panic(fmt.Sprintf("derive the user code key: %v", err))
	}
	return key
}

// handleKeys are the keys one handle is stored, found and removed under.
type handleKeys struct {
	store  string
	find   []string
	remove []string
}

func (k Keys) of(kind storage.HandleKind, handle string) handleKeys {
	hashed := k.hashed(kind, handle)
	mode := k.Storage()
	switch {
	case mode == storage.HandleStorageHashedOnly || mayMatchHashedKey(handle):
		return handleKeys{store: hashed, find: []string{hashed}, remove: []string{hashed}}
	case mode == storage.HandleStorageRaw:
		return handleKeys{store: handle, find: []string{handle, hashed}, remove: []string{handle, hashed}}
	default:
		return handleKeys{store: hashed, find: []string{hashed, handle, hashed}, remove: []string{handle, hashed}}
	}
}

func (k Keys) hashed(kind storage.HandleKind, handle string) string {
	if kind == storage.HandleKindUserCode && k.UserCodeKey != nil {
		if key := k.UserCodeKey(); key != nil {
			return storage.KeyedHandleKey(key, kind, handle)
		}
	}
	return storage.HandleKey(kind, handle)
}

// found reports a record found under key to FoundUnhashed when it is an
// unhashed one that new records would not be stored under.
func (k Keys) found(kind storage.HandleKind, handle string, key string) {
	if k.FoundUnhashed != nil && key == handle && k.Storage() == storage.HandleStorageHashed {
		k.FoundUnhashed(kind)
	}
}

// markerOfHashedKeys is HandleKeyPrefix as mayMatchHashedKey compares it.
const markerOfHashedKeys = "wicketh1"

// mayMatchHashedKey reports whether a database may take handle for a hashed
// key: a collation can ignore case, punctuation, spaces, accents, width and
// characters without weight. Such a value never reaches a store, or the key of
// a record could be presented in place of its handle. The empty string is
// among them, since no record belongs to it.
func mayMatchHashedKey(handle string) bool {
	if handle == "" {
		return true
	}
	folded := make([]byte, 0, len(handle))
	for i := range len(handle) {
		c := handle[i]
		switch {
		case c < 0x20 || c > 0x7e:
			return true
		case 'A' <= c && c <= 'Z':
			folded = append(folded, c+'a'-'A')
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
			folded = append(folded, c)
		}
	}
	return strings.Contains(string(folded), markerOfHashedKeys)
}

// closeStore closes the decorated store when it can be closed.
func closeStore(store any) error {
	if closer, ok := store.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// AuthorizationCodeStore stores authorization codes under the keys of their handles.
type AuthorizationCodeStore struct {
	storage.AuthorizationCodeStore
	keys Keys
}

// NewAuthorizationCodeStore decorates store.
func NewAuthorizationCodeStore(store storage.AuthorizationCodeStore, keys Keys) *AuthorizationCodeStore {
	return &AuthorizationCodeStore{AuthorizationCodeStore: store, keys: keys}
}

// Close closes the decorated store when it can be closed.
func (s *AuthorizationCodeStore) Close() error { return closeStore(s.AuthorizationCodeStore) }

func (s *AuthorizationCodeStore) StoreAuthorizationCode(ctx context.Context, handle string, data *models.AuthorizationCode) error {
	return s.AuthorizationCodeStore.StoreAuthorizationCode(ctx, s.keys.of(storage.HandleKindAuthorizationCode, handle).store, data)
}

func (s *AuthorizationCodeStore) GetAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error) {
	for _, key := range s.keys.of(storage.HandleKindAuthorizationCode, handle).find {
		record, err := s.AuthorizationCodeStore.GetAuthorizationCode(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindAuthorizationCode, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *AuthorizationCodeStore) TakeAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error) {
	for _, key := range s.keys.of(storage.HandleKindAuthorizationCode, handle).find {
		record, err := s.AuthorizationCodeStore.TakeAuthorizationCode(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindAuthorizationCode, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCode(ctx context.Context, handle string) error {
	for _, key := range s.keys.of(storage.HandleKindAuthorizationCode, handle).remove {
		if err := s.AuthorizationCodeStore.RemoveAuthorizationCode(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return nil
}

// RefreshTokenStore stores refresh tokens under the keys of their handles.
type RefreshTokenStore struct {
	storage.RefreshTokenStore
	keys Keys
}

// NewRefreshTokenStore decorates store.
func NewRefreshTokenStore(store storage.RefreshTokenStore, keys Keys) *RefreshTokenStore {
	return &RefreshTokenStore{RefreshTokenStore: store, keys: keys}
}

// Close closes the decorated store when it can be closed.
func (s *RefreshTokenStore) Close() error { return closeStore(s.RefreshTokenStore) }

func (s *RefreshTokenStore) StoreRefreshToken(ctx context.Context, handle string, data *models.RefreshToken) error {
	return s.RefreshTokenStore.StoreRefreshToken(ctx, s.keys.of(storage.HandleKindRefreshToken, handle).store, data)
}

func (s *RefreshTokenStore) GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error) {
	for _, key := range s.keys.of(storage.HandleKindRefreshToken, handle).find {
		record, err := s.RefreshTokenStore.GetRefreshToken(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindRefreshToken, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *RefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, data *models.RefreshToken, expectedVersion int) error {
	for _, key := range s.keys.of(storage.HandleKindRefreshToken, handle).find {
		err := s.RefreshTokenStore.UpdateRefreshToken(ctx, key, data, expectedVersion)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err == nil {
			s.keys.found(storage.HandleKindRefreshToken, handle, key)
		}
		return err
	}
	return storage.ErrNotFound
}

func (s *RefreshTokenStore) RemoveRefreshToken(ctx context.Context, handle string) error {
	for _, key := range s.keys.of(storage.HandleKindRefreshToken, handle).remove {
		if err := s.RefreshTokenStore.RemoveRefreshToken(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return nil
}

// ReferenceTokenStore stores reference tokens under the keys of their handles.
type ReferenceTokenStore struct {
	storage.ReferenceTokenStore
	keys Keys
}

// NewReferenceTokenStore decorates store.
func NewReferenceTokenStore(store storage.ReferenceTokenStore, keys Keys) *ReferenceTokenStore {
	return &ReferenceTokenStore{ReferenceTokenStore: store, keys: keys}
}

// Close closes the decorated store when it can be closed.
func (s *ReferenceTokenStore) Close() error { return closeStore(s.ReferenceTokenStore) }

func (s *ReferenceTokenStore) StoreReferenceToken(ctx context.Context, handle string, data *models.Token) error {
	return s.ReferenceTokenStore.StoreReferenceToken(ctx, s.keys.of(storage.HandleKindReferenceToken, handle).store, data)
}

func (s *ReferenceTokenStore) GetReferenceToken(ctx context.Context, handle string) (*models.Token, error) {
	for _, key := range s.keys.of(storage.HandleKindReferenceToken, handle).find {
		record, err := s.ReferenceTokenStore.GetReferenceToken(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindReferenceToken, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *ReferenceTokenStore) RemoveReferenceToken(ctx context.Context, handle string) error {
	for _, key := range s.keys.of(storage.HandleKindReferenceToken, handle).remove {
		if err := s.ReferenceTokenStore.RemoveReferenceToken(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return nil
}

// DeviceFlowStore stores device authorizations under the keys of their handles.
type DeviceFlowStore struct {
	storage.DeviceFlowStore
	keys Keys
}

// NewDeviceFlowStore decorates store.
func NewDeviceFlowStore(store storage.DeviceFlowStore, keys Keys) *DeviceFlowStore {
	return &DeviceFlowStore{DeviceFlowStore: store, keys: keys}
}

// Close closes the decorated store when it can be closed.
func (s *DeviceFlowStore) Close() error { return closeStore(s.DeviceFlowStore) }

func (s *DeviceFlowStore) StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error {
	return s.DeviceFlowStore.StoreDeviceAuthorization(ctx,
		s.keys.of(storage.HandleKindDeviceCode, deviceCode).store,
		s.keys.of(storage.HandleKindUserCode, userCode).store,
		data)
}

func (s *DeviceFlowStore) FindByUserCode(ctx context.Context, handle string) (*models.DeviceCode, error) {
	for _, key := range s.keys.of(storage.HandleKindUserCode, handle).find {
		record, err := s.DeviceFlowStore.FindByUserCode(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindUserCode, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *DeviceFlowStore) FindByDeviceCode(ctx context.Context, handle string) (*models.DeviceCode, error) {
	for _, key := range s.keys.of(storage.HandleKindDeviceCode, handle).find {
		record, err := s.DeviceFlowStore.FindByDeviceCode(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindDeviceCode, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *DeviceFlowStore) UpdateByUserCode(ctx context.Context, handle string, data *models.DeviceCode, expectedVersion int) error {
	for _, key := range s.keys.of(storage.HandleKindUserCode, handle).find {
		err := s.DeviceFlowStore.UpdateByUserCode(ctx, key, data, expectedVersion)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err == nil {
			s.keys.found(storage.HandleKindUserCode, handle, key)
		}
		return err
	}
	return storage.ErrNotFound
}

func (s *DeviceFlowStore) TakeByDeviceCode(ctx context.Context, handle string) (*models.DeviceCode, error) {
	for _, key := range s.keys.of(storage.HandleKindDeviceCode, handle).find {
		record, err := s.DeviceFlowStore.TakeByDeviceCode(ctx, key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// A store that answers neither a record nor an error found none.
		if record != nil {
			s.keys.found(storage.HandleKindDeviceCode, handle, key)
			return record, nil
		}
	}
	return nil, storage.ErrNotFound
}

func (s *DeviceFlowStore) RemoveByDeviceCode(ctx context.Context, handle string) error {
	for _, key := range s.keys.of(storage.HandleKindDeviceCode, handle).remove {
		if err := s.DeviceFlowStore.RemoveByDeviceCode(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return nil
}
