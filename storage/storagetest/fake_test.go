// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// The fake adapters below are minimal independent store adapters. They
// serve two purposes: they prove the suite passes against an adapter that
// shares nothing with the in-repo stores, and they are what the flawed
// doubles of selfcheck_test.go wrap to prove that the suite's MUST cases
// reject an adapter that loses a field or compares versions non-atomically.

type fakeAuthorizationCodeStore struct {
	medium fakeMedium
	mu     sync.Mutex
	items  map[string]*models.AuthorizationCode
}

func newFakeAuthorizationCodeStore() *fakeAuthorizationCodeStore {
	return &fakeAuthorizationCodeStore{items: map[string]*models.AuthorizationCode{}}
}

func (s *fakeAuthorizationCodeStore) StoreAuthorizationCode(ctx context.Context, handle string, code *models.AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[handle]; ok {
		return storage.ErrDuplicateHandle
	}
	s.items[handle] = through(&s.medium, opStore, code)
	return nil
}

func (s *fakeAuthorizationCodeStore) GetAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, ok := s.items[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, code), nil
}

// TakeAuthorizationCode finds and deletes under the same lock hold, which is
// what makes the take atomic.
func (s *fakeAuthorizationCodeStore) TakeAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, ok := s.items[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	delete(s.items, handle)
	return through(&s.medium, opTake, code), nil
}

func (s *fakeAuthorizationCodeStore) RemoveAuthorizationCode(ctx context.Context, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, handle)
	return nil
}

func (s *fakeAuthorizationCodeStore) RemoveAuthorizationCodesByClient(ctx context.Context, clientId string) (int, error) {
	if clientId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, code := range s.items {
		if code.ClientId == clientId {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

func (s *fakeAuthorizationCodeStore) RemoveAuthorizationCodesBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, code := range s.items {
		if code.SessionId == sessionId {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

func (s *fakeAuthorizationCodeStore) RemoveAuthorizationCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(code *models.AuthorizationCode) bool {
		return code.SubjectId() == subjectId
	}), nil
}

func (s *fakeAuthorizationCodeStore) RemoveAuthorizationCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(code *models.AuthorizationCode) bool {
		return code.SubjectId() == subjectId && code.ClientId == clientId
	}), nil
}

func (s *fakeAuthorizationCodeStore) removeWhere(match func(*models.AuthorizationCode) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, code := range s.items {
		if match(code) {
			delete(s.items, handle)
			count++
		}
	}
	return count
}

func (s *fakeAuthorizationCodeStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, code := range s.items {
		if code.CreationTime.Add(time.Duration(code.Lifetime) * time.Second).Before(cutoff) {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

type fakeRefreshTokenStore struct {
	medium fakeMedium
	mu     sync.Mutex
	items  map[string]*models.RefreshToken
}

func newFakeRefreshTokenStore() *fakeRefreshTokenStore {
	return &fakeRefreshTokenStore{items: map[string]*models.RefreshToken{}}
}

func (s *fakeRefreshTokenStore) StoreRefreshToken(ctx context.Context, handle string, token *models.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[handle]; ok {
		return storage.ErrDuplicateHandle
	}
	stored := through(&s.medium, opStore, token)
	stored.Version = 1
	s.items[handle] = stored
	token.Version = 1
	return nil
}

func (s *fakeRefreshTokenStore) GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.items[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, token), nil
}

func (s *fakeRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.items[handle]
	if !ok {
		return storage.ErrNotFound
	}
	if current.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	stored := through(&s.medium, opUpdate, token)
	stored.Version = current.Version + 1
	s.items[handle] = stored
	token.Version = stored.Version
	return nil
}

func (s *fakeRefreshTokenStore) RemoveRefreshToken(ctx context.Context, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, handle)
	return nil
}

func (s *fakeRefreshTokenStore) RemoveRefreshTokensByClient(ctx context.Context, clientId string) (int, error) {
	if clientId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		if token.ClientId == clientId {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

func (s *fakeRefreshTokenStore) RemoveRefreshTokensBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		if token.SessionId == sessionId {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

func (s *fakeRefreshTokenStore) RemoveOnlineRefreshTokensBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		if token.SessionId == sessionId && !slices.Contains(token.AuthorizedScopes, "offline_access") {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

func (s *fakeRefreshTokenStore) RemoveRefreshTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(token *models.RefreshToken) bool {
		return token.SubjectId() == subjectId
	}), nil
}

func (s *fakeRefreshTokenStore) RemoveRefreshTokensBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if subjectId == "" || clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(token *models.RefreshToken) bool {
		return token.SubjectId() == subjectId && token.ClientId == clientId
	}), nil
}

func (s *fakeRefreshTokenStore) removeWhere(match func(*models.RefreshToken) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		if match(token) {
			delete(s.items, handle)
			count++
		}
	}
	return count
}

func (s *fakeRefreshTokenStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		if token.CreationTime.Add(time.Duration(token.Lifetime) * time.Second).Before(cutoff) {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

// ConformsTo exercises the optional credential contract: an adapter that
// exposes the method must report the suite version it was verified against.
func (s *fakeRefreshTokenStore) ConformsTo() string {
	return SuiteVersion
}

// fakeReferenceTokenStore keeps one row per handle with the subject, client
// and session in columns of their own, the way a table would.
type fakeReferenceTokenStore struct {
	medium fakeMedium
	mu     sync.Mutex
	rows   map[string]fakeReferenceTokenRow
}

type fakeReferenceTokenRow struct {
	subjectId, clientId, sessionId string
	token                          models.Token
}

func newFakeReferenceTokenStore() *fakeReferenceTokenStore {
	return &fakeReferenceTokenStore{rows: map[string]fakeReferenceTokenRow{}}
}

func (s *fakeReferenceTokenStore) StoreReferenceToken(ctx context.Context, handle string, token *models.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[handle]; ok {
		return storage.ErrDuplicateHandle
	}
	s.rows[handle] = fakeReferenceTokenRow{
		subjectId: token.GrantSubjectId(),
		clientId:  token.ClientId,
		sessionId: token.SessionId(),
		token:     *through(&s.medium, opStore, token),
	}
	return nil
}

func (s *fakeReferenceTokenStore) GetReferenceToken(ctx context.Context, handle string) (*models.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row.token), nil
}

func (s *fakeReferenceTokenStore) RemoveReferenceToken(ctx context.Context, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, handle)
	return nil
}

func (s *fakeReferenceTokenStore) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	s.removeWhere(func(row fakeReferenceTokenRow) bool {
		return row.subjectId == subjectId && row.clientId == clientId
	})
	return nil
}

func (s *fakeReferenceTokenStore) RemoveReferenceTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(row fakeReferenceTokenRow) bool { return row.subjectId == subjectId }), nil
}

func (s *fakeReferenceTokenStore) RemoveReferenceTokensByClient(ctx context.Context, clientId string) (int, error) {
	if clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(row fakeReferenceTokenRow) bool { return row.clientId == clientId }), nil
}

func (s *fakeReferenceTokenStore) RemoveReferenceTokensBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	return s.removeWhere(func(row fakeReferenceTokenRow) bool { return row.sessionId == sessionId }), nil
}

func (s *fakeReferenceTokenStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	return s.removeWhere(func(row fakeReferenceTokenRow) bool {
		return row.token.CreationTime.Add(time.Duration(row.token.Lifetime) * time.Second).Before(cutoff)
	}), nil
}

func (s *fakeReferenceTokenStore) removeWhere(match func(fakeReferenceTokenRow) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, row := range s.rows {
		if match(row) {
			delete(s.rows, handle)
			count++
		}
	}
	return count
}

func (s *fakeReferenceTokenStore) ConformsTo() string {
	return SuiteVersion
}

// fakeUserConsentStore keeps one row per subject and client pair.
type fakeUserConsentStore struct {
	medium fakeMedium
	mu     sync.Mutex
	rows   map[fakeConsentKey]models.Consent
}

type fakeConsentKey struct{ subjectId, clientId string }

func newFakeUserConsentStore() *fakeUserConsentStore {
	return &fakeUserConsentStore{rows: map[fakeConsentKey]models.Consent{}}
}

func (s *fakeUserConsentStore) StoreUserConsent(ctx context.Context, consent *models.Consent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[fakeConsentKey{consent.SubjectId, consent.ClientId}] = *through(&s.medium, opStore, consent)
	return nil
}

func (s *fakeUserConsentStore) GetUserConsent(ctx context.Context, subjectId, clientId string) (*models.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[fakeConsentKey{subjectId, clientId}]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return through(&s.medium, opRead, &row), nil
}

func (s *fakeUserConsentStore) GetAllUserConsents(ctx context.Context, subjectId string) ([]*models.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*models.Consent, 0)
	for key, row := range s.rows {
		if key.subjectId == subjectId {
			out = append(out, through(&s.medium, opList, &row))
		}
	}
	return out, nil
}

func (s *fakeUserConsentStore) RemoveUserConsent(ctx context.Context, subjectId, clientId string) error {
	s.removeWhere(func(key fakeConsentKey, _ models.Consent) bool {
		return key.subjectId == subjectId && key.clientId == clientId
	})
	return nil
}

func (s *fakeUserConsentStore) RemoveUserConsentsByClient(ctx context.Context, clientId string) (int, error) {
	if clientId == "" {
		return 0, nil
	}
	return s.removeWhere(func(key fakeConsentKey, _ models.Consent) bool { return key.clientId == clientId }), nil
}

func (s *fakeUserConsentStore) RemoveUserConsentsBySubject(ctx context.Context, subjectId string) (int, error) {
	if subjectId == "" {
		return 0, nil
	}
	return s.removeWhere(func(key fakeConsentKey, _ models.Consent) bool { return key.subjectId == subjectId }), nil
}

func (s *fakeUserConsentStore) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	return s.removeWhere(func(_ fakeConsentKey, row models.Consent) bool {
		return row.Expiration != nil && row.Expiration.Before(cutoff)
	}), nil
}

func (s *fakeUserConsentStore) removeWhere(match func(fakeConsentKey, models.Consent) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for key, row := range s.rows {
		if match(key, row) {
			delete(s.rows, key)
			count++
		}
	}
	return count
}

func (s *fakeUserConsentStore) ConformsTo() string {
	return SuiteVersion
}

// TestFakeAuthorizationCodeStoreConformanceE2E runs the full suite against an
// independent minimal adapter. This is the reference run; the flawed
// doubles in selfcheck_test.go are checked against it in child processes.
func TestFakeAuthorizationCodeStoreConformanceE2E(t *testing.T) {
	RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
		return newFakeAuthorizationCodeStore()
	}, WithMay(true))
}

func TestFakeRefreshTokenStoreConformanceE2E(t *testing.T) {
	RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
		return newFakeRefreshTokenStore()
	}, WithMay(true))
}

func TestFakeReferenceTokenStoreConformanceE2E(t *testing.T) {
	RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
		return newFakeReferenceTokenStore()
	}, WithMay(true))
}

func TestFakeUserConsentStoreConformanceE2E(t *testing.T) {
	RunUserConsentStoreSuite(t, func() storage.UserConsentStore {
		return newFakeUserConsentStore()
	}, WithMay(true))
}
