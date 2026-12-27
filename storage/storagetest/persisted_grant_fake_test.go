// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// fakePersistedGrantStore is a minimal independent persisted grant adapter:
// one row per key, filtered by the set fields of a filter combined with a
// logical AND. Filtered reads and removals refuse a filter that
// PersistedGrantFilter.Validate rejects, the way an adapter that guards
// against an unbounded query would.
type fakePersistedGrantStore struct {
	medium fakeMedium
	mu     sync.Mutex
	rows   map[string]models.PersistedGrant // by key
}

func newFakePersistedGrantStore() *fakePersistedGrantStore {
	return &fakePersistedGrantStore{rows: map[string]models.PersistedGrant{}}
}

// fakeGrantMatches reports whether grant satisfies every set field of filter.
func fakeGrantMatches(filter *storage.PersistedGrantFilter, grant *models.PersistedGrant) bool {
	switch {
	case filter.SubjectId != "" && grant.SubjectId != filter.SubjectId:
		return false
	case filter.SessionId != "" && grant.SessionId != filter.SessionId:
		return false
	case filter.ClientId != "" && grant.ClientId != filter.ClientId:
		return false
	case len(filter.ClientIds) > 0 && !slices.Contains(filter.ClientIds, grant.ClientId):
		return false
	case filter.Type != "" && grant.Type != filter.Type:
		return false
	case len(filter.Types) > 0 && !slices.Contains(filter.Types, grant.Type):
		return false
	}
	return true
}

func (s *fakePersistedGrantStore) Store(ctx context.Context, grant *models.PersistedGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[grant.Key] = *through(&s.medium, opStore, grant)
	return nil
}

func (s *fakePersistedGrantStore) Get(ctx context.Context, key string) (*models.PersistedGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[key]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row), nil
}

func (s *fakePersistedGrantStore) GetAll(ctx context.Context, filter *storage.PersistedGrantFilter) ([]*models.PersistedGrant, error) {
	if err := filter.Validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*models.PersistedGrant, 0)
	for _, row := range s.rows {
		if fakeGrantMatches(filter, &row) {
			out = append(out, through(&s.medium, opList, &row))
		}
	}
	return out, nil
}

func (s *fakePersistedGrantStore) Remove(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, key)
	return nil
}

func (s *fakePersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if err := filter.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, row := range s.rows {
		if fakeGrantMatches(filter, &row) {
			delete(s.rows, key)
		}
	}
	return nil
}

func (s *fakePersistedGrantStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for key, row := range s.rows {
		if row.Expiration != nil && row.Expiration.Before(cutoff) {
			delete(s.rows, key)
			count++
		}
	}
	return count, nil
}
