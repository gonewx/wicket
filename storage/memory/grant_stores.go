// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"sync"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

type MemoryPersistedGrantStore struct {
	mu     sync.Mutex
	grants map[string]*models.PersistedGrant
}

func NewMemoryPersistedGrantStore() *MemoryPersistedGrantStore {
	return &MemoryPersistedGrantStore{grants: map[string]*models.PersistedGrant{}}
}

// Store writes a grant under its Key. The write is an upsert: storing a grant
// whose Key already exists replaces the stored record, matching the interface
// contract for the caller-chosen natural key.
func (s *MemoryPersistedGrantStore) Store(ctx context.Context, grant *models.PersistedGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[grant.Key] = grant
	return nil
}

func (s *MemoryPersistedGrantStore) Get(ctx context.Context, key string) (*models.PersistedGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	grant, ok := s.grants[key]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return grant, nil
}

func (s *MemoryPersistedGrantStore) GetAll(ctx context.Context, filter *storage.PersistedGrantFilter) ([]*models.PersistedGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*models.PersistedGrant, 0)
	for _, grant := range s.grants {
		if grantMatches(filter, grant) {
			out = append(out, grant)
		}
	}
	return out, nil
}

func (s *MemoryPersistedGrantStore) Remove(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.grants, key)
	return nil
}

func (s *MemoryPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, grant := range s.grants {
		if grantMatches(filter, grant) {
			delete(s.grants, key)
		}
	}
	return nil
}

func (s *MemoryPersistedGrantStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for key, grant := range s.grants {
		if grant.Expiration != nil && grant.Expiration.Before(cutoff) {
			delete(s.grants, key)
			count++
		}
	}
	return count, nil
}

func grantMatches(filter *storage.PersistedGrantFilter, grant *models.PersistedGrant) bool {
	if filter == nil || grant == nil {
		return false
	}
	if filter.SubjectId != "" && grant.SubjectId != filter.SubjectId {
		return false
	}
	if filter.SessionId != "" && grant.SessionId != filter.SessionId {
		return false
	}
	if filter.ClientId != "" && grant.ClientId != filter.ClientId {
		return false
	}
	if len(filter.ClientIds) > 0 && !utils.Contains(filter.ClientIds, grant.ClientId) {
		return false
	}
	if filter.Type != "" && grant.Type != filter.Type {
		return false
	}
	if len(filter.Types) > 0 && !utils.Contains(filter.Types, grant.Type) {
		return false
	}
	return true
}

type MemoryDeviceFlowStore struct {
	mu           sync.Mutex
	byUserCode   map[string]*models.DeviceCode
	byDeviceCode map[string]*models.DeviceCode
	userByDevice map[string]string
}

func NewMemoryDeviceFlowStore() *MemoryDeviceFlowStore {
	return &MemoryDeviceFlowStore{
		byUserCode:   map[string]*models.DeviceCode{},
		byDeviceCode: map[string]*models.DeviceCode{},
		userByDevice: map[string]string{},
	}
}

// StoreDeviceAuthorization writes a record under the caller-supplied device
// and user codes. The write is insert-only: either code already being present
// fails with ErrDuplicateHandle, matching the interface contract. The stored
// record carries version 1, written back to the caller's data.Version.
func (s *MemoryDeviceFlowStore) StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byDeviceCode[deviceCode]; ok {
		return storage.ErrDuplicateHandle
	}
	if _, ok := s.byUserCode[userCode]; ok {
		return storage.ErrDuplicateHandle
	}
	data.Version = 1
	s.byUserCode[userCode] = data
	s.byDeviceCode[deviceCode] = data
	s.userByDevice[deviceCode] = userCode
	return nil
}

func (s *MemoryDeviceFlowStore) FindByUserCode(ctx context.Context, userCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.byUserCode[userCode]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return data, nil
}

func (s *MemoryDeviceFlowStore) FindByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.byDeviceCode[deviceCode]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return data, nil
}

// UpdateByUserCode replaces the record stored under userCode, and the record
// under the matching device code with it, so both lookups return the new
// record. A user code that is not stored fails with ErrNotFound. The update is
// version-guarded: a stored version other than expectedVersion fails with
// ErrVersionConflict and leaves the stored record untouched; on success the
// new record carries expectedVersion+1, written back to data.Version. The
// stored record is replaced by the caller's pointer, never modified in place,
// so a record previously returned by a find is not changed by a later update.
func (s *MemoryDeviceFlowStore) UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.byUserCode[userCode]
	if !ok {
		return storage.ErrNotFound
	}
	if current.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	data.Version = expectedVersion + 1
	s.byUserCode[userCode] = data
	for deviceCode, stored := range s.userByDevice {
		if stored == userCode {
			s.byDeviceCode[deviceCode] = data
			break
		}
	}
	return nil
}

// TakeByDeviceCode removes the record stored under deviceCode together with
// its user code and returns it, all under one lock acquisition, so of any
// number of concurrent takes exactly one returns the record. A miss returns
// (nil, ErrNotFound). Expiry is not judged.
func (s *MemoryDeviceFlowStore) TakeByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.byDeviceCode[deviceCode]
	if !ok {
		return nil, storage.ErrNotFound
	}
	userCode := s.userByDevice[deviceCode]
	delete(s.byDeviceCode, deviceCode)
	delete(s.userByDevice, deviceCode)
	delete(s.byUserCode, userCode)
	return data, nil
}

func (s *MemoryDeviceFlowStore) RemoveByDeviceCode(ctx context.Context, deviceCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	userCode := s.userByDevice[deviceCode]
	delete(s.byDeviceCode, deviceCode)
	delete(s.userByDevice, deviceCode)
	delete(s.byUserCode, userCode)
	return nil
}

// RemoveDeviceCodesBySession deletes every record whose SessionId equals
// sessionId, removing its device code and user code together, and returns how
// many records were removed. An empty sessionId matches nothing.
func (s *MemoryDeviceFlowStore) RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, userCode := range s.userByDevice {
		data := s.byDeviceCode[deviceCode]
		if data == nil || data.SessionId != sessionId {
			continue
		}
		delete(s.byDeviceCode, deviceCode)
		delete(s.userByDevice, deviceCode)
		delete(s.byUserCode, userCode)
		count++
	}
	return count, nil
}

// RemoveDeviceCodesBySubject deletes every record whose subject is subjectId,
// removing its device code and user code together, and returns how many
// records were removed. An empty subjectId matches nothing.
func (s *MemoryDeviceFlowStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.DeviceCode) bool { return data.SubjectId() == subjectId }), nil
}

// RemoveDeviceCodesBySubjectAndClient deletes the records of subjectId that
// belong to clientId, the way RemoveDeviceCodesBySubject does. An empty
// argument matches nothing.
func (s *MemoryDeviceFlowStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.DeviceCode) bool {
		return data.SubjectId() == subjectId && data.ClientId == clientId
	}), nil
}

// removeWhere deletes every record match reports, with both of its codes,
// under one lock acquisition and returns how many records were removed.
func (s *MemoryDeviceFlowStore) removeWhere(match func(*models.DeviceCode) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, userCode := range s.userByDevice {
		data := s.byDeviceCode[deviceCode]
		if data == nil || !match(data) {
			continue
		}
		delete(s.byDeviceCode, deviceCode)
		delete(s.userByDevice, deviceCode)
		delete(s.byUserCode, userCode)
		count++
	}
	return count
}

func (s *MemoryDeviceFlowStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, userCode := range s.userByDevice {
		data := s.byDeviceCode[deviceCode]
		if data == nil || data.CreationTime.Add(time.Duration(data.Lifetime)*time.Second).Before(cutoff) {
			delete(s.byDeviceCode, deviceCode)
			delete(s.userByDevice, deviceCode)
			delete(s.byUserCode, userCode)
			count++
		}
	}
	return count, nil
}

type MemoryBackchannelAuthenticationRequestStore struct {
	mu       sync.Mutex
	requests map[string]*models.BackchannelAuthenticationRequest
}

func NewMemoryBackchannelAuthenticationRequestStore() *MemoryBackchannelAuthenticationRequestStore {
	return &MemoryBackchannelAuthenticationRequestStore{requests: map[string]*models.BackchannelAuthenticationRequest{}}
}

// StoreBackchannelAuthenticationRequest writes a record under the
// caller-supplied request id. The write is insert-only: a request id that
// already exists fails with ErrDuplicateHandle, matching the interface
// contract. The stored record carries version 1, written back to the caller's
// data.Version.
func (s *MemoryBackchannelAuthenticationRequestStore) StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.requests[requestID]; ok {
		return storage.ErrDuplicateHandle
	}
	data.Version = 1
	s.requests[requestID] = data
	return nil
}

func (s *MemoryBackchannelAuthenticationRequestStore) FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*models.BackchannelAuthenticationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.requests[requestID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return data, nil
}

// UpdateBackchannelAuthenticationRequest replaces the record stored under
// requestID. A request id that is not stored fails with ErrNotFound. The
// update is version-guarded: a stored version other than expectedVersion
// fails with ErrVersionConflict and leaves the stored record untouched; on
// success the new record carries expectedVersion+1, written back to
// data.Version. The stored record is replaced by the caller's pointer, never
// modified in place, so a record previously returned by a find is not changed
// by a later update.
func (s *MemoryBackchannelAuthenticationRequestStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.requests[requestID]
	if !ok {
		return storage.ErrNotFound
	}
	if current.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	data.Version = expectedVersion + 1
	s.requests[requestID] = data
	return nil
}

func (s *MemoryBackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequest(ctx context.Context, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.requests, requestID)
	return nil
}

// RemoveBackchannelAuthenticationRequestsBySubject deletes every request of
// the user subjectId, whatever its status, and returns how many were removed.
// An empty subjectId matches nothing.
func (s *MemoryBackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(request *models.BackchannelAuthenticationRequest) bool {
		return request.GrantSubjectId() == subjectId
	}), nil
}

// RemoveBackchannelAuthenticationRequestsBySubjectAndClient deletes the
// requests of subjectId that belong to clientId, the way
// RemoveBackchannelAuthenticationRequestsBySubject does. An empty argument
// matches nothing.
func (s *MemoryBackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(request *models.BackchannelAuthenticationRequest) bool {
		return request.GrantSubjectId() == subjectId && request.ClientId == clientId
	}), nil
}

// removeWhere deletes every request match reports under one lock acquisition
// and returns how many were removed.
func (s *MemoryBackchannelAuthenticationRequestStore) removeWhere(match func(*models.BackchannelAuthenticationRequest) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for requestID, request := range s.requests {
		if match(request) {
			delete(s.requests, requestID)
			count++
		}
	}
	return count
}

func (s *MemoryBackchannelAuthenticationRequestStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for requestID, request := range s.requests {
		if !request.ExpirationTime.IsZero() && request.ExpirationTime.Before(cutoff) {
			delete(s.requests, requestID)
			count++
		}
	}
	return count, nil
}
