// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// RunRefreshTokenStoreSuite runs the conformance suite for a
// storage.RefreshTokenStore. newStore must return a fresh empty store on each
// call.
func RunRefreshTokenStoreSuite(t *testing.T, newStore func() storage.RefreshTokenStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.GetRefreshToken(cancelledContext(), "missing")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		token := newRefreshToken("client-a")
		err := store.StoreRefreshToken(cancelledContext(), "handle-1", token)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.GetRefreshToken(context.Background(), "handle-1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetRefreshToken(context.Background(), "missing")
		if got != nil {
			t.Fatalf("Get(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "DuplicateHandleRejected", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newRefreshToken("client-a")
		if err := store.StoreRefreshToken(context.Background(), "handle-1", first); err != nil {
			t.Fatalf("first store: %v", err)
		}
		second := newRefreshToken("client-b")
		if err := store.StoreRefreshToken(context.Background(), "handle-1", second); !errors.Is(err, storage.ErrDuplicateHandle) {
			t.Fatalf("second store error = %v, want ErrDuplicateHandle", err)
		}
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get after collision: %v", err)
		}
		expectRecord(t, got)
		if got.ClientId != "client-a" {
			t.Fatalf("stored ClientId = %q, want original %q", got.ClientId, "client-a")
		}
	})
	mustCase(t, "VersionConflictKeepsRecord", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		original := newRefreshToken("client-a")
		if err := store.StoreRefreshToken(context.Background(), "handle-1", original); err != nil {
			t.Fatalf("store: %v", err)
		}
		update := newRefreshToken("client-b")
		err := store.UpdateRefreshToken(context.Background(), "handle-1", update, 99)
		if !errors.Is(err, storage.ErrVersionConflict) {
			t.Fatalf("update with wrong version = %v, want ErrVersionConflict", err)
		}
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get after conflict: %v", err)
		}
		expectRecord(t, got)
		if got.ClientId != "client-a" {
			t.Fatalf("stored ClientId = %q, want original %q", got.ClientId, "client-a")
		}
	})
	mustCase(t, "VersionIncrementsAndWritesBack", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		original := newRefreshToken("client-a")
		if err := store.StoreRefreshToken(context.Background(), "handle-1", original); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		expectRecord(t, got)
		if got.Version != 1 {
			t.Fatalf("stored Version after store = %d, want 1", got.Version)
		}
		rotated := newRefreshToken("client-a")
		if err := store.UpdateRefreshToken(context.Background(), "handle-1", rotated, 1); err != nil {
			t.Fatalf("update: %v", err)
		}
		if rotated.Version != 2 {
			t.Fatalf("caller Version after update = %d, want 2", rotated.Version)
		}
		got, err = store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get after update: %v", err)
		}
		expectRecord(t, got)
		if got.Version != 2 {
			t.Fatalf("stored Version after update = %d, want 2", got.Version)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
	// (refresh token rotation and revocation). A revoked or rotated-away
	// token must not come back: updating a handle that does not exist fails
	// with ErrNotFound and creates no record. The core relies on the
	// sentinel: services/impl/refresh_token_rotation.go and
	// core_refresh_token_service.go map ErrNotFound from the update to
	// invalid_grant, whereas an upserting adapter would revive a deleted
	// token and an opaque error would surface as a server error.
	mustCase(t, "UpdateMissingHandleNotFound", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for _, expectedVersion := range []int{0, 1} {
			err := store.UpdateRefreshToken(context.Background(), "missing", newRefreshToken("client-a"), expectedVersion)
			if !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("Update(missing, version %d) = %v, want ErrNotFound", expectedVersion, err)
			}
			_, err = store.GetRefreshToken(context.Background(), "missing")
			expectNotFound(t, err)
		}

		if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveRefreshToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("remove: %v", err)
		}
		err := store.UpdateRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a"), 1)
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Update(removed handle) = %v, want ErrNotFound", err)
		}
		_, err = store.GetRefreshToken(context.Background(), "handle-1")
		expectNotFound(t, err)
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		token := newRefreshToken("client-a")
		token.CreationTime = fixedExpired
		token.Lifetime = 60
		if err := store.StoreRefreshToken(context.Background(), "handle-1", token); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("expired token not readable: %v", err)
		}
		if got == nil || got.ClientId != "client-a" {
			t.Fatalf("Get(expired) = %v, want the stored token", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newRefreshToken("client-a")
		expired.CreationTime = fixedExpired
		expired.Lifetime = 60
		alive := newRefreshToken("client-b")
		alive.CreationTime = fixedAlive
		alive.Lifetime = 3600
		boundary := newRefreshToken("client-c")
		boundary.CreationTime = fixedNow.Add(-60 * time.Second)
		boundary.Lifetime = 60
		for _, tok := range []*models.RefreshToken{expired, alive, boundary} {
			if err := store.StoreRefreshToken(context.Background(), tok.ClientId, tok); err != nil {
				t.Fatalf("store: %v", err)
			}
		}
		count, err := store.RemoveExpired(context.Background(), fixedNow)
		if err != nil {
			t.Fatalf("RemoveExpired: %v", err)
		}
		if count != 1 {
			t.Fatalf("RemoveExpired count = %d, want 1", count)
		}
		if _, err := store.GetRefreshToken(context.Background(), "client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired token still present: %v", err)
		}
		if _, err := store.GetRefreshToken(context.Background(), "client-b"); err != nil {
			t.Fatalf("alive token removed: %v", err)
		}
		if _, err := store.GetRefreshToken(context.Background(), "client-c"); err != nil {
			t.Fatalf("boundary token removed: %v", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc7009 (revocation)
	// and https://www.rfc-editor.org/rfc/rfc6749#section-6 (rotation).
	// Revocation removes the token entirely; a later lookup must miss.
	mustCase(t, "RevocationRemovesToken", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveRefreshToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("remove: %v", err)
		}
		_, err := store.GetRefreshToken(context.Background(), "handle-1")
		expectNotFound(t, err)
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
	// The storage face of the rotation replay defense: once a token has been
	// rotated, updating with a stale expected version must fail.
	cfg.mayCase(t, "RotationReplayBlocked", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.UpdateRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a"), 1); err != nil {
			t.Fatalf("first rotation: %v", err)
		}
		err := store.UpdateRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a"), 1)
		if !errors.Is(err, storage.ErrVersionConflict) {
			t.Fatalf("replay update error = %v, want ErrVersionConflict", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
	// and the one-time rule that a single versioned write decides who
	// redeems a token: concurrent updates under the same expected version
	// succeed exactly once, every other one fails with ErrVersionConflict.
	// An adapter that checks the version and writes in two steps lets two
	// callers redeem the same token, so the case is MUST-graded.
	// The rounds repeat the race on one store, each under a handle of its own.
	mustCase(t, "ConcurrentUpdateSucceedsOnce", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		started := time.Now()
		for round := 0; moreUpdateRounds(round, time.Since(started)); round++ {
			expectOneUpdate(t, store, fmt.Sprintf("handle-%d", round))
		}
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.RefreshTokenStore) {
			_ = store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a"))
			_, _ = store.GetRefreshToken(context.Background(), "handle-1")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.RemoveRefreshToken(context.Background(), "handle-1")
		})
	})
	mustCase(t, "RemoveByClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for handle, clientId := range map[string]string{"a-1": "client-a", "a-2": "client-a", "b-1": "client-b"} {
			if err := store.StoreRefreshToken(context.Background(), handle, newRefreshToken(clientId)); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
		}
		count, err := store.RemoveRefreshTokensByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 2)
		for _, handle := range []string{"a-1", "a-2"} {
			_, err := store.GetRefreshToken(context.Background(), handle)
			expectNotFound(t, err)
		}
		if _, err := store.GetRefreshToken(context.Background(), "b-1"); err != nil {
			t.Fatalf("other client token removed: %v", err)
		}
		count, err = store.RemoveRefreshTokensByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySessionIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for handle, sessionId := range map[string]string{"s1-1": "session-1", "s1-2": "session-1", "s2-1": "session-2", "none": ""} {
			token := newRefreshToken("client-a")
			token.SessionId = sessionId
			if err := store.StoreRefreshToken(context.Background(), handle, token); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
		}
		count, err := store.RemoveRefreshTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 2)
		for _, handle := range []string{"s1-1", "s1-2"} {
			_, err := store.GetRefreshToken(context.Background(), handle)
			expectNotFound(t, err)
		}
		for _, handle := range []string{"s2-1", "none"} {
			if _, err := store.GetRefreshToken(context.Background(), handle); err != nil {
				t.Fatalf("token %s outside the session removed: %v", handle, err)
			}
		}
		count, err = store.RemoveRefreshTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveOnlineBySessionIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		seeds := []struct {
			handle, sessionId string
			scopes            []string
		}{
			{"online", "session-1", []string{"openid"}},
			{"online-extended", "session-1", []string{"openid", "offline_access_extended"}},
			{"online-nil-scopes", "session-1", nil},
			{"online-empty-scopes", "session-1", []string{}},
			{"offline", "session-1", []string{"openid", "offline_access"}},
			{"other-session", "session-2", []string{"openid"}},
			{"no-session", "", []string{"openid"}},
		}
		for _, seed := range seeds {
			token := newRefreshToken("client-a")
			token.SessionId = seed.sessionId
			token.AuthorizedScopes = seed.scopes
			if err := store.StoreRefreshToken(context.Background(), seed.handle, token); err != nil {
				t.Fatalf("store %s: %v", seed.handle, err)
			}
		}
		count, err := store.RemoveOnlineRefreshTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 4)
		for _, handle := range []string{"online", "online-extended", "online-nil-scopes", "online-empty-scopes"} {
			_, err := store.GetRefreshToken(context.Background(), handle)
			expectNotFound(t, err)
		}
		for _, handle := range []string{"offline", "other-session", "no-session"} {
			if _, err := store.GetRefreshToken(context.Background(), handle); err != nil {
				t.Fatalf("token %s outside the online tokens of the session removed: %v", handle, err)
			}
		}
		count, err = store.RemoveOnlineRefreshTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 0)
	})
	// The subject of a refresh token is RefreshToken.SubjectId(). A removal by
	// subject takes the tokens of every client and session, including tokens
	// that have expired, are marked consumed or were updated since they were
	// stored. A rotation that runs while the subject's tokens are removed
	// updates the rotated token last; that update must fail with ErrNotFound
	// and must not create the token again.
	mustCase(t, "RemoveBySubjectIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectRefreshTokens(t, store)
		count, err := store.RemoveRefreshTokensBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 5)
		removed := []string{"s1-a", "s1-a-expired", "s1-a-consumed", "s1-a-updated", "s1-b"}
		expectRefreshTokens(t, store, removed, []string{"s2-a", "none-a"})
		for _, handle := range removed {
			for _, version := range []int{1, 2} {
				err := store.UpdateRefreshToken(context.Background(), handle, newSubjectRefreshToken("subject-1", "client-a"), version)
				if !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("Update(%s, version %d) after the removal = %v, want ErrNotFound", handle, version, err)
				}
			}
		}
		expectRefreshTokens(t, store, removed, []string{"s2-a", "none-a"})
		count, err = store.RemoveRefreshTokensBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySubjectAndClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectRefreshTokens(t, store)
		count, err := store.RemoveRefreshTokensBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 4)
		expectRefreshTokens(t, store,
			[]string{"s1-a", "s1-a-expired", "s1-a-consumed", "s1-a-updated"},
			[]string{"s1-b", "s2-a", "none-a"})
		count, err = store.RemoveRefreshTokensBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.RefreshTokenStore, handle, subjectId string) error {
				return store.StoreRefreshToken(context.Background(), handle, newSubjectRefreshToken(subjectId, "client-a"))
			},
			func(store storage.RefreshTokenStore, handle, _ string) error {
				_, err := store.GetRefreshToken(context.Background(), handle)
				return err
			},
			map[string]func(storage.RefreshTokenStore, string) error{
				"RemoveRefreshTokensBySubject": func(store storage.RefreshTokenStore, subjectId string) error {
					_, err := store.RemoveRefreshTokensBySubject(context.Background(), subjectId)
					return err
				},
				"RemoveRefreshTokensBySubjectAndClient": func(store storage.RefreshTokenStore, subjectId string) error {
					_, err := store.RemoveRefreshTokensBySubjectAndClient(context.Background(), subjectId, "client-a")
					return err
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.RefreshTokenStore, handle, clientId string) error {
				return store.StoreRefreshToken(context.Background(), handle, newSubjectRefreshToken("subject-1", clientId))
			},
			func(store storage.RefreshTokenStore, handle, _ string) error {
				_, err := store.GetRefreshToken(context.Background(), handle)
				return err
			},
			map[string]func(storage.RefreshTokenStore, string) error{
				"RemoveRefreshTokensBySubjectAndClient": func(store storage.RefreshTokenStore, clientId string) error {
					_, err := store.RemoveRefreshTokensBySubjectAndClient(context.Background(), "subject-1", clientId)
					return err
				},
			})
	})
	mustCase(t, "ScopedRemoveEmptyArgumentMatchesNothing", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		blank := newRefreshToken("")
		blank.SessionId = ""
		if err := store.StoreRefreshToken(context.Background(), "blank", blank); err != nil {
			t.Fatalf("store: %v", err)
		}
		count, err := store.RemoveRefreshTokensByClient(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		count, err = store.RemoveRefreshTokensBySession(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		count, err = store.RemoveOnlineRefreshTokensBySession(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		if _, err := store.GetRefreshToken(context.Background(), "blank"); err != nil {
			t.Fatalf("token with empty fields removed by empty argument: %v", err)
		}
		for handle, token := range map[string]*models.RefreshToken{
			"no-subject": newSubjectRefreshToken("", "client-a"),
			"no-client":  newSubjectRefreshToken("subject-1", ""),
		} {
			if err := store.StoreRefreshToken(context.Background(), handle, token); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
		}
		count, err = store.RemoveRefreshTokensBySubject(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		for _, pair := range emptySubjectClientPairs {
			count, err = store.RemoveRefreshTokensBySubjectAndClient(context.Background(), pair[0], pair[1])
			expectRemovedCount(t, count, err, 0)
		}
		expectRefreshTokens(t, store, nil, []string{"blank", "no-subject", "no-client"})
	})
	// Concurrent duplicate revocations race to remove the same handle; the
	// loser must see success, not a failure the endpoint would surface.
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveRefreshToken(context.Background(), "missing"); err != nil {
			t.Fatalf("Remove(missing) = %v, want nil", err)
		}
		if err := store.RemoveRefreshToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.RemoveRefreshToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("Remove(already removed) = %v, want nil", err)
		}
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.RefreshTokenStore) {
			token := newRefreshToken("client-a")
			token.SessionId = "session-1"
			_ = store.StoreRefreshToken(context.Background(), "handle-1", token)
			_, _ = store.RemoveRefreshTokensBySession(context.Background(), "session-1")
			_ = store.StoreRefreshToken(context.Background(), "handle-2", token)
			_, _ = store.RemoveRefreshTokensByClient(context.Background(), "client-a")
			_ = store.StoreRefreshToken(context.Background(), "handle-3", token)
			_, _ = store.RemoveOnlineRefreshTokensBySession(context.Background(), "session-1")
			_ = store.StoreRefreshToken(context.Background(), "handle-4", newSubjectRefreshToken("subject-1", "client-a"))
			_, _ = store.RemoveRefreshTokensBySubject(context.Background(), "subject-1")
			_ = store.StoreRefreshToken(context.Background(), "handle-5", newSubjectRefreshToken("subject-1", "client-a"))
			_, _ = store.RemoveRefreshTokensBySubjectAndClient(context.Background(), "subject-1", "client-a")
		})
	})
	runRoundTrips(t, cfg, newStore, refreshTokenRoundTrips)
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// Repeating the concurrent update widens the chance that a store which compares
// the version and writes in two steps interleaves at least once. A store gets
// updateRoundsMin rounds however long they take, and a fast one more of them
// until updateRoundsTime has passed or updateRoundsMax are done. The time only
// decides whether another round starts; no verdict depends on it.
const (
	updateRoundsMin  = 200
	updateRoundsMax  = 5000
	updateRoundsTime = time.Second
	updateWriters    = 16
)

func moreUpdateRounds(done int, elapsed time.Duration) bool {
	return done < updateRoundsMin || done < updateRoundsMax && elapsed < updateRoundsTime
}

// expectOneUpdate stores a token and checks that of updateWriters updates
// under its version one succeeds and the others fail with ErrVersionConflict.
func expectOneUpdate(t testing.TB, store storage.RefreshTokenStore, handle string) {
	t.Helper()
	if err := store.StoreRefreshToken(context.Background(), handle, newRefreshToken("client-a")); err != nil {
		t.Fatalf("store %s: %v", handle, err)
	}
	start := make(chan struct{})
	errs := make([]error, updateWriters)
	var wg sync.WaitGroup
	for i := range updateWriters {
		wg.Go(func() {
			update := newRefreshToken("client-a")
			update.RotatedTo = fmt.Sprintf("%s-%d", handle, i)
			<-start
			errs[i] = store.UpdateRefreshToken(context.Background(), handle, update, 1)
		})
	}
	close(start)
	wg.Wait()
	succeeded := 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case !errors.Is(err, storage.ErrVersionConflict):
			t.Fatalf("losing update of %s: error = %v, want ErrVersionConflict", handle, err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d concurrent updates of %s succeeded, want exactly 1", succeeded, handle)
	}
	got, err := store.GetRefreshToken(context.Background(), handle)
	if err != nil {
		t.Fatalf("Get %s after updates: %v", handle, err)
	}
	expectRecord(t, got)
	if got.Version != 2 {
		t.Fatalf("stored Version of %s = %d, want 2", handle, got.Version)
	}
}

// assertRefreshAccessToken checks the access token model stored for
// resource in a refresh token read back from the store.
func assertRefreshAccessToken(t testing.TB, when string, got *models.RefreshToken, resource, clientId string, tokenType wicket.AccessTokenType, includeJwtId bool) {
	t.Helper()
	token := got.AccessTokens[resource]
	if token == nil {
		t.Fatalf("AccessTokens[%q] %s is missing; entries: %d", resource, when, len(got.AccessTokens))
	}
	if token.ClientId != clientId {
		t.Fatalf("AccessTokens[%q].ClientId %s = %q, want %q", resource, when, token.ClientId, clientId)
	}
	if token.AccessTokenType != tokenType {
		t.Fatalf("AccessTokens[%q].AccessTokenType %s = %v, want %v", resource, when, token.AccessTokenType, tokenType)
	}
	if token.IncludeJwtId != includeJwtId {
		t.Fatalf("AccessTokens[%q].IncludeJwtId %s = %v, want %v", resource, when, token.IncludeJwtId, includeJwtId)
	}
}

// storeSubjectRefreshTokens stores tokens of subject-1 for two clients, among
// them an expired one, one marked consumed and one updated since it was
// stored, a token of subject-2 for the same client and session, and a token
// without a subject.
func storeSubjectRefreshTokens(t *testing.T, store storage.RefreshTokenStore) {
	t.Helper()
	inSession := newSubjectRefreshToken("subject-1", "client-a")
	inSession.SessionId = "session-1"
	expired := newSubjectRefreshToken("subject-1", "client-a")
	expired.CreationTime = fixedExpired
	expired.Lifetime = 60
	otherSubject := newSubjectRefreshToken("subject-2", "client-a")
	otherSubject.SessionId = "session-1"
	for handle, token := range map[string]*models.RefreshToken{
		"s1-a":          inSession,
		"s1-a-expired":  expired,
		"s1-a-consumed": newSubjectRefreshToken("subject-1", "client-a"),
		"s1-a-updated":  newSubjectRefreshToken("subject-1", "client-a"),
		"s1-b":          newSubjectRefreshToken("subject-1", "client-b"),
		"s2-a":          otherSubject,
		"none-a":        newSubjectRefreshToken("", "client-a"),
	} {
		if err := store.StoreRefreshToken(context.Background(), handle, token); err != nil {
			t.Fatalf("store %s: %v", handle, err)
		}
	}
	consumedAt := fixedNow.Add(90 * time.Second)
	consumed := newSubjectRefreshToken("subject-1", "client-a")
	consumed.ConsumedTime = &consumedAt
	consumed.RotatedTo = "s1-a-updated"
	updated := newSubjectRefreshToken("subject-1", "client-a")
	updated.Lifetime = 7200
	for handle, token := range map[string]*models.RefreshToken{"s1-a-consumed": consumed, "s1-a-updated": updated} {
		if err := store.UpdateRefreshToken(context.Background(), handle, token, 1); err != nil {
			t.Fatalf("update %s: %v", handle, err)
		}
	}
}

// expectRefreshTokens checks that the removed handles miss and that the kept
// ones are still readable.
func expectRefreshTokens(t *testing.T, store storage.RefreshTokenStore, removed, kept []string) {
	t.Helper()
	for _, handle := range removed {
		if _, err := store.GetRefreshToken(context.Background(), handle); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Get(%s) after the removal = %v, want ErrNotFound", handle, err)
		}
	}
	for _, handle := range kept {
		if _, err := store.GetRefreshToken(context.Background(), handle); err != nil {
			t.Fatalf("token %s outside the scope removed: %v", handle, err)
		}
	}
}

func newSubjectRefreshToken(subjectId, clientId string) *models.RefreshToken {
	token := newRefreshToken(clientId)
	token.Subject = subjectPrincipal(subjectId)
	return token
}

func newRefreshToken(clientId string) *models.RefreshToken {
	return &models.RefreshToken{
		CreationTime:     fixedNow,
		Lifetime:         3600,
		ClientId:         clientId,
		AuthorizedScopes: []string{"openid", "profile"},
	}
}

// Derived from: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
// A rotated refresh token is kept marked as consumed together with the
// handle issued in its place, so a later replay can be traced to the
// tokens issued after it. Both fields must survive the round trip: an
// adapter that drops ConsumedTime lets the consumed token be redeemed
// again, so the case is MUST-graded.
func checkConsumedMark(t testing.TB, store storage.RefreshTokenStore) {
	if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
		t.Fatalf("store: %v", err)
	}
	consumed := newRefreshToken("client-a")
	consumedAt := fixedNow.Add(90 * time.Second)
	consumed.ConsumedTime = &consumedAt
	consumed.RotatedTo = "handle-2"
	if err := store.UpdateRefreshToken(context.Background(), "handle-1", consumed, 1); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err := store.GetRefreshToken(context.Background(), "handle-1")
	if err != nil {
		t.Fatalf("Get after update: %v", err)
	}
	expectRecord(t, got)
	if got.ConsumedTime == nil || !got.ConsumedTime.Equal(consumedAt) {
		t.Fatalf("ConsumedTime = %v, want %v", got.ConsumedTime, consumedAt)
	}
	if got.RotatedTo != "handle-2" {
		t.Fatalf("RotatedTo = %q, want %q", got.RotatedTo, "handle-2")
	}
}

// The core dates a refresh token stored without a creation time on its
// first successful redemption, and under sliding expiration rewrites its
// lifetime on every redemption; both reach the store through an update.
// The update must therefore write CreationTime and Lifetime back, and
// RemoveExpired must judge the record by the updated values. A token that
// comes back from the first write without them would start a new lifetime.
func checkLifetimeUpdate(t testing.TB, store storage.RefreshTokenStore) {
	if err := store.StoreRefreshToken(context.Background(), "handle-1", newRefreshToken("client-a")); err != nil {
		t.Fatalf("store: %v", err)
	}
	stored, err := store.GetRefreshToken(context.Background(), "handle-1")
	if err != nil {
		t.Fatalf("Get after store: %v", err)
	}
	expectRecord(t, stored)
	expectFields(t, "after store", newRefreshToken("client-a"), stored, refreshTokenFields.of("LifetimeUpdateRoundTrips"))
	oldExpiry := stored.CreationTime.Add(time.Duration(stored.Lifetime) * time.Second)

	created := fixedNow.Add(30 * time.Minute)
	const lifetime = 7200
	update := newRefreshToken("client-a")
	update.CreationTime = created
	update.Lifetime = lifetime
	if err := store.UpdateRefreshToken(context.Background(), "handle-1", update, stored.Version); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err := store.GetRefreshToken(context.Background(), "handle-1")
	if err != nil {
		t.Fatalf("Get after update: %v", err)
	}
	expectRecord(t, got)
	if !got.CreationTime.Equal(created) {
		t.Fatalf("CreationTime = %v, want %v", got.CreationTime, created)
	}
	if got.Lifetime != lifetime {
		t.Fatalf("Lifetime = %d, want %d", got.Lifetime, lifetime)
	}

	newExpiry := created.Add(lifetime * time.Second)
	if !newExpiry.After(oldExpiry) {
		t.Fatalf("fixture: updated expiry %v is not after the stored expiry %v", newExpiry, oldExpiry)
	}
	cutoff := oldExpiry.Add(newExpiry.Sub(oldExpiry) / 2)
	removed, err := store.RemoveExpired(context.Background(), cutoff)
	if err != nil {
		t.Fatalf("RemoveExpired: %v", err)
	}
	if removed != 0 {
		t.Fatalf("RemoveExpired between the old and the updated expiry removed %d records, want 0", removed)
	}
	if _, err := store.GetRefreshToken(context.Background(), "handle-1"); err != nil {
		t.Fatalf("Get after RemoveExpired: %v", err)
	}

	removed, err = store.RemoveExpired(context.Background(), newExpiry.Add(time.Second))
	if err != nil {
		t.Fatalf("RemoveExpired past the updated expiry: %v", err)
	}
	if removed != 1 {
		t.Fatalf("RemoveExpired past the updated expiry removed %d records, want 1", removed)
	}
	_, err = store.GetRefreshToken(context.Background(), "handle-1")
	expectNotFound(t, err)
}

// The core reads the access token model a refresh token carries per
// resource (the AccessTokens map) to issue the next access token, and a
// DPoP-bound refresh token is redeemed only with a proof of the same key.
// Losing the model's ClientId or AccessTokenType, an entry of the map, or
// the thumbprint changes what the redemption issues or unbinds the token.
// The model's IncludeJwtId is part of the same record and is checked
// with them, although the redemption takes it from the client's current
// configuration. Each field must survive both the store and the update.
// The thumbprint is written at creation and never changed, so the update
// carries the same value; the access token models change on update.
func checkAccessTokensAndProofBinding(t testing.TB, store storage.RefreshTokenStore) {
	stored := newRefreshToken("client-a")
	stored.DPoPKeyThumbprint = "refresh-key-thumbprint"
	stored.AccessTokens = map[string]*models.Token{
		"":                    {ClientId: "access-default-stored", AccessTokenType: wicket.AccessTokenTypeReference, IncludeJwtId: true},
		"https://api.example": {ClientId: "access-resource-stored", AccessTokenType: wicket.AccessTokenTypeReference, IncludeJwtId: true},
	}
	if err := store.StoreRefreshToken(context.Background(), "handle-1", stored); err != nil {
		t.Fatalf("store: %v", err)
	}
	got, err := store.GetRefreshToken(context.Background(), "handle-1")
	if err != nil {
		t.Fatalf("Get after store: %v", err)
	}
	expectRecord(t, got)
	assertRefreshAccessToken(t, "after store", got, "", "access-default-stored", wicket.AccessTokenTypeReference, true)
	assertRefreshAccessToken(t, "after store", got, "https://api.example", "access-resource-stored", wicket.AccessTokenTypeReference, true)
	if got.DPoPKeyThumbprint != "refresh-key-thumbprint" {
		t.Fatalf("DPoPKeyThumbprint after store = %q, want %q", got.DPoPKeyThumbprint, "refresh-key-thumbprint")
	}

	// AccessTokenType and IncludeJwtId have two values only: the default
	// entry switches each to the other one, while the resource entry
	// keeps the non-zero value so an update that zeroes the field is
	// still caught.
	updated := newRefreshToken("client-a")
	updated.DPoPKeyThumbprint = "refresh-key-thumbprint"
	updated.AccessTokens = map[string]*models.Token{
		"":                    {ClientId: "access-default-updated", AccessTokenType: wicket.AccessTokenTypeJwt, IncludeJwtId: false},
		"https://api.example": {ClientId: "access-resource-updated", AccessTokenType: wicket.AccessTokenTypeReference, IncludeJwtId: true},
	}
	if err := store.UpdateRefreshToken(context.Background(), "handle-1", updated, got.Version); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err = store.GetRefreshToken(context.Background(), "handle-1")
	if err != nil {
		t.Fatalf("Get after update: %v", err)
	}
	expectRecord(t, got)
	assertRefreshAccessToken(t, "after update", got, "", "access-default-updated", wicket.AccessTokenTypeJwt, false)
	assertRefreshAccessToken(t, "after update", got, "https://api.example", "access-resource-updated", wicket.AccessTokenTypeReference, true)
	if got.DPoPKeyThumbprint != "refresh-key-thumbprint" {
		t.Fatalf("DPoPKeyThumbprint after update = %q, want %q", got.DPoPKeyThumbprint, "refresh-key-thumbprint")
	}
}

// checkEmptyResourceRestriction checks that an empty resource list and nil stay
// different, after the store and after an update from one to the other. Empty
// says that the user authorized no resource, so a refresh may not name one; nil
// says that there was no authorization step and restricts nothing. An adapter
// that reads the empty list back as nil lifts the restriction, and one that
// reads nil back as the empty list refuses refreshes that name a resource.
func checkEmptyResourceRestriction(t testing.TB, store storage.RefreshTokenStore) {
	empty, none := []string{}, []string(nil)
	for _, steps := range [][][]string{{empty, none, empty}, {none, empty, none}} {
		handle := fmt.Sprintf("handle-%t", steps[0] == nil)
		version := 0
		for i, resources := range steps {
			token := newRefreshToken("client-a")
			token.AuthorizedResourceGaps = resources
			when := "after store"
			if i == 0 {
				expectNoError(t, "store", store.StoreRefreshToken(context.Background(), handle, token))
			} else {
				when = "after update"
				expectNoError(t, "update", store.UpdateRefreshToken(context.Background(), handle, token, version))
			}
			got, err := store.GetRefreshToken(context.Background(), handle)
			expectNoError(t, "Get "+when, err)
			expectRecord(t, got)
			if len(got.AuthorizedResourceGaps) != 0 || (got.AuthorizedResourceGaps == nil) != (resources == nil) {
				want := "an empty non-nil slice, which allows no resource"
				if resources == nil {
					want = "nil, which restricts nothing"
				}
				t.Fatalf("AuthorizedResourceGaps %s = %#v, want %s", when, got.AuthorizedResourceGaps, want)
			}
			version = got.Version
		}
	}
}

// Unless the client updates the claims on refresh, the next access token
// takes its audience from the saved one, and introspection relies on it as
// it does for a reference token.
func checkAccessTokenAudiences(t testing.TB, store storage.RefreshTokenStore) {
	const resource = "https://api.example"
	token := func(audiences map[string][]string) *models.RefreshToken {
		refresh := newRefreshToken("client-a")
		refresh.AccessTokens = map[string]*models.Token{}
		for key, list := range audiences {
			refresh.AccessTokens[key] = &models.Token{ClientId: "client-a", Audiences: slices.Clone(list)}
		}
		return refresh
	}
	read := func(when string, want map[string][]string) *models.RefreshToken {
		t.Helper()
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get %s: %v", when, err)
		}
		expectRecord(t, got)
		for key, audiences := range want {
			access := got.AccessTokens[key]
			if access == nil {
				t.Fatalf("AccessTokens[%q] %s is missing; entries: %d", key, when, len(got.AccessTokens))
			}
			expectAudiences(t, fmt.Sprintf("AccessTokens[%q] %s", key, when), access.Audiences, audiences)
		}
		return got
	}

	stored := map[string][]string{
		"":       {"https://api.example/a", "https://api.example/A", "urn:example:b"},
		resource: {resource},
	}
	if err := store.StoreRefreshToken(context.Background(), "handle-1", token(stored)); err != nil {
		t.Fatalf("store: %v", err)
	}
	got := read("after store", stored)

	updated := map[string][]string{
		"":       {"urn:example:c"},
		resource: {resource, "https://API.example"},
	}
	if err := store.UpdateRefreshToken(context.Background(), "handle-1", token(updated), got.Version); err != nil {
		t.Fatalf("update: %v", err)
	}
	read("after update", updated)
}
