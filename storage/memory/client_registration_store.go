// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// clientRegistrationRecord is one stored registration: the client as the
// opaque bytes of storage.EncodeClient next to the visible fields.
type clientRegistrationRecord struct {
	client                        []byte
	origins                       []string
	revision                      int
	registrationAccessTokenDigest string
	registrationTime              time.Time
}

// MemoryClientRegistrationStore keeps client registrations in process memory.
// It implements storage.ClientRegistrationStore and storage.ClientOriginLookup
// on the same data. Every read decodes a fresh copy, so a caller changing a
// returned client does not change the store.
type MemoryClientRegistrationStore struct {
	mu         sync.Mutex
	records    map[string]*clientRegistrationRecord
	tombstones map[string]struct{}
	// byOrigin holds the records of each allowed origin by client id. put and
	// drop change it together with records, under mu.
	byOrigin map[string]map[string]*clientRegistrationRecord
}

var (
	_ storage.ClientRegistrationStore = (*MemoryClientRegistrationStore)(nil)
	_ storage.ClientOriginLookup      = (*MemoryClientRegistrationStore)(nil)
)

// NewMemoryClientRegistrationStore returns an empty store.
func NewMemoryClientRegistrationStore() *MemoryClientRegistrationStore {
	return &MemoryClientRegistrationStore{
		records:    map[string]*clientRegistrationRecord{},
		tombstones: map[string]struct{}{},
		byOrigin:   map[string]map[string]*clientRegistrationRecord{},
	}
}

// put stores record under clientId in place of the current one. It is called
// with mu held.
func (s *MemoryClientRegistrationStore) put(clientId string, record *clientRegistrationRecord) {
	s.drop(clientId)
	s.records[clientId] = record
	for _, origin := range record.origins {
		if s.byOrigin[origin] == nil {
			s.byOrigin[origin] = map[string]*clientRegistrationRecord{}
		}
		s.byOrigin[origin][clientId] = record
	}
}

// drop removes the record of clientId, if there is one. It is called with mu
// held.
func (s *MemoryClientRegistrationStore) drop(clientId string) {
	record, ok := s.records[clientId]
	if !ok {
		return
	}
	delete(s.records, clientId)
	for _, origin := range record.origins {
		delete(s.byOrigin[origin], clientId)
		if len(s.byOrigin[origin]) == 0 {
			delete(s.byOrigin, origin)
		}
	}
}

func registrationClientId(registration *models.ClientRegistration) (string, error) {
	if registration == nil || registration.Client == nil {
		return "", errors.New("memory: client registration carries no client")
	}
	if registration.Client.ClientId == "" {
		return "", errors.New("memory: client registration carries no client id")
	}
	return registration.Client.ClientId, nil
}

func encodeRegistration(registration *models.ClientRegistration, revision int) (*clientRegistrationRecord, error) {
	data, err := storage.EncodeClient(registration.Client)
	if err != nil {
		return nil, fmt.Errorf("memory: %w", err)
	}
	return &clientRegistrationRecord{
		client:                        data,
		origins:                       slices.Clone(registration.Client.AllowedCorsOrigins),
		revision:                      revision,
		registrationAccessTokenDigest: registration.RegistrationAccessTokenDigest,
		registrationTime:              registration.RegistrationTime,
	}, nil
}

func (r *clientRegistrationRecord) decode() (*models.ClientRegistration, error) {
	client, err := storage.DecodeClient(r.client)
	if err != nil {
		return nil, fmt.Errorf("memory: %w", err)
	}
	return &models.ClientRegistration{
		Client:                        client,
		Revision:                      r.revision,
		RegistrationAccessTokenDigest: r.registrationAccessTokenDigest,
		RegistrationTime:              r.registrationTime,
	}, nil
}

// RegisterClient stores a new registration under its client id and returns
// revision 1. A registered or removed client id fails with
// storage.ErrDuplicateHandle.
func (s *MemoryClientRegistrationStore) RegisterClient(ctx context.Context, registration *models.ClientRegistration) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	clientId, err := registrationClientId(registration)
	if err != nil {
		return 0, err
	}
	record, err := encodeRegistration(registration, 1)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[clientId]; ok {
		return 0, fmt.Errorf("memory: register client %q: %w", clientId, storage.ErrDuplicateHandle)
	}
	if _, ok := s.tombstones[clientId]; ok {
		return 0, fmt.Errorf("memory: register removed client %q: %w", clientId, storage.ErrDuplicateHandle)
	}
	s.put(clientId, record)
	return record.revision, nil
}

// FindClientRegistration returns a fresh copy of the registration of a
// client id, or storage.ErrNotFound.
func (s *MemoryClientRegistrationStore) FindClientRegistration(ctx context.Context, clientId string) (*models.ClientRegistration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	record, ok := s.records[clientId]
	s.mu.Unlock()
	if !ok {
		return nil, storage.ErrNotFound
	}
	return record.decode()
}

// FindClientById returns a fresh copy of the registered client, or
// storage.ErrNotFound.
func (s *MemoryClientRegistrationStore) FindClientById(ctx context.Context, clientId string) (*models.Client, error) {
	registration, err := s.FindClientRegistration(ctx, clientId)
	if err != nil {
		return nil, err
	}
	return registration.Client, nil
}

// UpdateClientRegistration replaces the registration of its client id when
// the stored revision equals expectedRevision and returns the new revision.
func (s *MemoryClientRegistrationStore) UpdateClientRegistration(ctx context.Context, registration *models.ClientRegistration, expectedRevision int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	clientId, err := registrationClientId(registration)
	if err != nil {
		return 0, err
	}
	record, err := encodeRegistration(registration, expectedRevision+1)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.records[clientId]
	if !ok {
		return 0, storage.ErrNotFound
	}
	if current.revision != expectedRevision {
		return 0, fmt.Errorf("memory: update client %q: stored revision %d, expected %d: %w", clientId, current.revision, expectedRevision, storage.ErrVersionConflict)
	}
	s.put(clientId, record)
	return record.revision, nil
}

// RemoveClientRegistration removes the registration of a client id when the
// stored revision equals expectedRevision and leaves a tombstone.
func (s *MemoryClientRegistrationStore) RemoveClientRegistration(ctx context.Context, clientId string, expectedRevision int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.records[clientId]
	if !ok {
		return storage.ErrNotFound
	}
	if current.revision != expectedRevision {
		return fmt.Errorf("memory: remove client %q: stored revision %d, expected %d: %w", clientId, current.revision, expectedRevision, storage.ErrVersionConflict)
	}
	s.drop(clientId)
	s.tombstones[clientId] = struct{}{}
	return nil
}

// recordsOf returns up to limit records that allow origin and reports whether
// there are more.
func (s *MemoryClientRegistrationStore) recordsOf(origin string, limit int) ([]*clientRegistrationRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	listed := s.byOrigin[origin]
	records := make([]*clientRegistrationRecord, 0, min(limit, len(listed)))
	for _, record := range listed {
		if len(records) == limit {
			return records, true
		}
		records = append(records, record)
	}
	return records, false
}

// FindClientsByAllowedOrigin returns fresh copies of the registered clients
// whose AllowedCorsOrigins contain origin exactly, without filtering on
// Enabled. A miss returns an empty slice. It decodes the matching clients
// only.
func (s *MemoryClientRegistrationStore) FindClientsByAllowedOrigin(ctx context.Context, origin string) ([]*models.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	records, _ := s.recordsOf(origin, math.MaxInt)
	matches := make([]*models.Client, 0, len(records))
	for _, record := range records {
		registration, err := record.decode()
		if err != nil {
			return nil, err
		}
		matches = append(matches, registration.Client)
	}
	return matches, nil
}

// AnyClientAllowsOrigin reports whether accept returns true for one of the
// clients FindClientsByAllowedOrigin finds. It decodes them one at a time, in
// no particular order, and stops at the first one accepted, so the work does
// not grow with the number of clients that share an origin.
func (s *MemoryClientRegistrationStore) AnyClientAllowsOrigin(ctx context.Context, origin string, accept func(*models.Client) bool) (bool, error) {
	// A few records nearly always decide; only when all of them are refused
	// the others are looked at.
	for _, limit := range []int{8, math.MaxInt} {
		records, more := s.recordsOf(origin, limit)
		for _, record := range records {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			registration, err := record.decode()
			if err != nil {
				return false, err
			}
			if accept(registration.Client) {
				return true, nil
			}
		}
		if !more {
			break
		}
	}
	return false, ctx.Err()
}
