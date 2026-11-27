// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// MemoryStore is the built-in in-memory session store. Its read methods return
// expired records as stored and never reclaim on read: expiry judgement lives
// in the core, and space is reclaimed only through DeleteExpired.
type MemoryStore struct {
	mu       sync.RWMutex
	sessions map[string]*Record
	subjects map[string]map[string]struct{}
}

// NewMemoryStore builds an empty in-memory session store. The clock parameter
// is kept for signature compatibility and is not read: the store does not
// judge expiry.
func NewMemoryStore(clock Clock) *MemoryStore {
	return &MemoryStore{
		sessions: make(map[string]*Record),
		subjects: make(map[string]map[string]struct{}),
	}
}

// GetSession returns a copy of the stored record, expired or not, or
// ErrSessionNotFound when it is absent.
func (s *MemoryStore) GetSession(ctx context.Context, sessionID string) (*Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.sessions[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	return copyRecord(rec), nil
}

func (s *MemoryStore) CreateSession(ctx context.Context, session *Record) error {
	if session == nil || session.SessionID == "" {
		return fmt.Errorf("session record and session id are required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.sessions[session.SessionID]; exists {
		return fmt.Errorf("session %s already exists", session.SessionID)
	}

	cp := *session
	cp.ClientIDs = append([]string(nil), session.ClientIDs...)
	s.sessions[session.SessionID] = &cp
	s.indexSubject(session.SubjectID, session.SessionID)

	return nil
}

func (s *MemoryStore) UpdateSession(ctx context.Context, session *Record) error {
	if session == nil || session.SessionID == "" {
		return fmt.Errorf("session record and session id are required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.sessions[session.SessionID]
	if !ok {
		return nil
	}

	if existing.SubjectID != session.SubjectID {
		s.unindexSubject(existing.SubjectID, session.SessionID)
	}

	cp := *session
	cp.ClientIDs = append([]string(nil), session.ClientIDs...)
	s.sessions[session.SessionID] = &cp
	s.indexSubject(session.SubjectID, session.SessionID)

	return nil
}

// AddClientID atomically appends a client id to the stored session's client
// list, deduplicating. It is a no-op (nil error) when the session is absent, so
// a caller racing with logout does not resurrect the record. It does not judge
// expiry: callers judge it before writing.
func (s *MemoryStore) AddClientID(ctx context.Context, sessionID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	rec.AddClientID(clientID)
	return nil
}

// RenewSession sets the stored record's Renewed and Expires under the write
// lock, leaving its other fields as stored, and returns a copy of the renewed
// record. It does not judge expiry. A missing session returns
// (nil, ErrSessionNotFound) and creates nothing.
func (s *MemoryStore) RenewSession(ctx context.Context, sessionID string, renewed, expires time.Time) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	rec.Renewed = renewed
	rec.Expires = expires
	return copyRecord(rec), nil
}

// TouchSession sets the stored record's Renewed under the write lock, leaving
// its other fields as stored. It does not judge expiry. A missing session
// returns ErrSessionNotFound and creates nothing.
func (s *MemoryStore) TouchSession(ctx context.Context, sessionID string, renewed time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	rec.Renewed = renewed
	return nil
}

func (s *MemoryStore) DeleteSession(ctx context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}

	s.unindexSubject(rec.SubjectID, sessionID)
	delete(s.sessions, sessionID)
	return nil
}

// GetSessionsBySubjectID lists copies of the subject's records, expired ones
// included.
func (s *MemoryStore) GetSessionsBySubjectID(ctx context.Context, subjectID string) ([]*Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ids, ok := s.subjects[subjectID]
	if !ok {
		return nil, nil
	}

	result := make([]*Record, 0, len(ids))
	for id := range ids {
		rec := s.sessions[id]
		if rec == nil {
			continue
		}
		result = append(result, copyRecord(rec))
	}
	return result, nil
}

func (s *MemoryStore) DeleteSessionsBySubjectID(ctx context.Context, subjectID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids, ok := s.subjects[subjectID]
	if !ok {
		return 0, nil
	}

	count := 0
	for id := range ids {
		if _, exists := s.sessions[id]; exists {
			delete(s.sessions, id)
			count++
		}
	}
	delete(s.subjects, subjectID)

	return count, nil
}

// DeleteExpired removes sessions whose Expires is set and precedes cutoff,
// returning how many were removed. It reclaims space only; expiry judgement
// remains on the core side.
func (s *MemoryStore) DeleteExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	count := 0
	for id, rec := range s.sessions {
		if !rec.Expires.IsZero() && rec.Expires.Before(cutoff) {
			s.unindexSubject(rec.SubjectID, id)
			delete(s.sessions, id)
			count++
		}
	}
	return count, nil
}

// indexSubject records the session under its subject's reverse index. A session
// with an empty subject id is intentionally not indexed: it cannot be enumerated
// or invalidated by subject (there is no subject to key on). Callers that need
// subject-based management must supply a non-empty subject id.
//
// Caller must hold the write lock.
func (s *MemoryStore) indexSubject(subjectID, sessionID string) {
	if subjectID == "" {
		return
	}
	if s.subjects[subjectID] == nil {
		s.subjects[subjectID] = make(map[string]struct{})
	}
	s.subjects[subjectID][sessionID] = struct{}{}
}

// unindexSubject removes the session from its subject's reverse index, pruning
// the subject entry once its last session is gone. Caller must hold the write lock.
func (s *MemoryStore) unindexSubject(subjectID, sessionID string) {
	if subjectID == "" {
		return
	}
	set := s.subjects[subjectID]
	if set == nil {
		return
	}
	delete(set, sessionID)
	if len(set) == 0 {
		delete(s.subjects, subjectID)
	}
}

// copyRecord returns a copy of rec that shares no client-id backing array with
// the stored record. Caller must hold at least the read lock.
func copyRecord(rec *Record) *Record {
	cp := *rec
	cp.ClientIDs = append([]string(nil), rec.ClientIDs...)
	return &cp
}
