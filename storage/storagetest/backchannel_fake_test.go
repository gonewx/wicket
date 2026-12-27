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

// fakeBackchannelStore is a minimal independent CIBA request adapter: one row
// per auth_req_id holding a value copy, the way a table keyed by the request
// id would hold it.
type fakeBackchannelStore struct {
	medium fakeMedium
	mu     sync.Mutex
	rows   map[string]models.BackchannelAuthenticationRequest
}

func newFakeBackchannelStore() *fakeBackchannelStore {
	return &fakeBackchannelStore{rows: map[string]models.BackchannelAuthenticationRequest{}}
}

func (s *fakeBackchannelStore) StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[requestID]; ok {
		return storage.ErrDuplicateHandle
	}
	data.Version = 1
	s.rows[requestID] = *through(&s.medium, opStore, data)
	return nil
}

func (s *fakeBackchannelStore) FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*models.BackchannelAuthenticationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[requestID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row), nil
}

func (s *fakeBackchannelStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[requestID]
	if !ok {
		return storage.ErrNotFound
	}
	if row.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	data.Version = expectedVersion + 1
	s.rows[requestID] = *through(&s.medium, opUpdate, data)
	return nil
}

func (s *fakeBackchannelStore) RemoveBackchannelAuthenticationRequest(ctx context.Context, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, requestID)
	return nil
}

func (s *fakeBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.BackchannelAuthenticationRequest) bool { return data.GrantSubjectId() == subjectId }), nil
}

func (s *fakeBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(data *models.BackchannelAuthenticationRequest) bool {
		return data.GrantSubjectId() == subjectId && data.ClientId == clientId
	}), nil
}

func (s *fakeBackchannelStore) removeWhere(match func(*models.BackchannelAuthenticationRequest) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for requestID, row := range s.rows {
		if match(&row) {
			delete(s.rows, requestID)
			count++
		}
	}
	return count
}

func (s *fakeBackchannelStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for requestID, row := range s.rows {
		if !row.ExpirationTime.IsZero() && row.ExpirationTime.Before(cutoff) {
			delete(s.rows, requestID)
			count++
		}
	}
	return count, nil
}

func (s *fakeBackchannelStore) ConformsTo() string {
	return SuiteVersion
}

func TestFakeBackchannelStoreConformanceE2E(t *testing.T) {
	RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore {
		return newFakeBackchannelStore()
	}, WithMay(true))
}
