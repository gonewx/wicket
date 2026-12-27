// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// fakeDeviceFlowStore is a minimal independent device-flow adapter: one row
// per authorization, reachable by its device code and by its user code, the
// way a table with two unique columns would hold it.
type fakeDeviceFlowStore struct {
	medium fakeMedium
	mu     sync.Mutex
	rows   map[string]*fakeDeviceFlowRow // by device code
}

type fakeDeviceFlowRow struct {
	userCode string
	data     models.DeviceCode
}

func newFakeDeviceFlowStore() *fakeDeviceFlowStore {
	return &fakeDeviceFlowStore{rows: map[string]*fakeDeviceFlowRow{}}
}

// byUserCode returns the device code and row stored under userCode. The
// caller holds s.mu.
func (s *fakeDeviceFlowStore) byUserCode(userCode string) (string, *fakeDeviceFlowRow) {
	for deviceCode, row := range s.rows {
		if row.userCode == userCode {
			return deviceCode, row
		}
	}
	return "", nil
}

func (s *fakeDeviceFlowStore) StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[deviceCode]; ok {
		return storage.ErrDuplicateHandle
	}
	if _, row := s.byUserCode(userCode); row != nil {
		return storage.ErrDuplicateHandle
	}
	data.Version = 1
	s.rows[deviceCode] = &fakeDeviceFlowRow{userCode: userCode, data: *through(&s.medium, opStore, data)}
	return nil
}

func (s *fakeDeviceFlowStore) FindByUserCode(ctx context.Context, userCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, row := s.byUserCode(userCode)
	if row == nil {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row.data), nil
}

func (s *fakeDeviceFlowStore) FindByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[deviceCode]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row.data), nil
}

func (s *fakeDeviceFlowStore) UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, row := s.byUserCode(userCode)
	if row == nil {
		return storage.ErrNotFound
	}
	if row.data.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	data.Version = expectedVersion + 1
	row.data = *through(&s.medium, opUpdate, data)
	return nil
}

func (s *fakeDeviceFlowStore) TakeByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[deviceCode]
	if !ok {
		return nil, storage.ErrNotFound
	}
	delete(s.rows, deviceCode)
	return through(&s.medium, opTake, &row.data), nil
}

func (s *fakeDeviceFlowStore) RemoveByDeviceCode(ctx context.Context, deviceCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, deviceCode)
	return nil
}

func (s *fakeDeviceFlowStore) RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, row := range s.rows {
		if row.data.SessionId == sessionId {
			delete(s.rows, deviceCode)
			count++
		}
	}
	return count, nil
}

func (s *fakeDeviceFlowStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.DeviceCode) bool { return data.SubjectId() == subjectId }), nil
}

func (s *fakeDeviceFlowStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.DeviceCode) bool {
		return data.SubjectId() == subjectId && data.ClientId == clientId
	}), nil
}

func (s *fakeDeviceFlowStore) removeWhere(match func(*models.DeviceCode) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, row := range s.rows {
		if match(&row.data) {
			delete(s.rows, deviceCode)
			count++
		}
	}
	return count
}

func (s *fakeDeviceFlowStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for deviceCode, row := range s.rows {
		if row.data.CreationTime.Add(time.Duration(row.data.Lifetime) * time.Second).Before(cutoff) {
			delete(s.rows, deviceCode)
			count++
		}
	}
	return count, nil
}

func (s *fakeDeviceFlowStore) ConformsTo() string {
	return SuiteVersion
}

func TestFakeDeviceFlowStoreConformanceE2E(t *testing.T) {
	RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore {
		return newFakeDeviceFlowStore()
	}, WithMay(true))
}
