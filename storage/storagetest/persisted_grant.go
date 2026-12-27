// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// RunPersistedGrantStoreSuite runs the conformance suite for a
// storage.PersistedGrantStore. newStore must return a fresh empty store on
// each call.
func RunPersistedGrantStoreSuite(t *testing.T, newStore func() storage.PersistedGrantStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.Get(cancelledContext(), "missing")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		grant := newPersistedGrant("key-1", "subject-1")
		err := store.Store(cancelledContext(), grant)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.Get(context.Background(), "key-1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.Get(context.Background(), "missing")
		if got != nil {
			t.Fatalf("Get(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "EmptyListReturnsEmptySlice", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: "nobody"})
		if err != nil {
			t.Fatalf("GetAll: %v", err)
		}
		expectEmptySlice(t, got)
	})
	mustCase(t, "UpsertReplacesByKey", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newPersistedGrant("key-1", "subject-1")
		first.Data = []byte("first")
		if err := store.Store(context.Background(), first); err != nil {
			t.Fatalf("first Store: %v", err)
		}
		second := newPersistedGrant("key-1", "subject-1")
		second.Data = []byte("second")
		if err := store.Store(context.Background(), second); err != nil {
			t.Fatalf("second Store: %v", err)
		}
		got, err := store.Get(context.Background(), "key-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		expectRecord(t, got)
		if string(got.Data) != "second" {
			t.Fatalf("stored Data = %q, want %q", got.Data, "second")
		}
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newPersistedGrant("key-1", "subject-1")
		expired.Expiration = &fixedExpired
		if err := store.Store(context.Background(), expired); err != nil {
			t.Fatalf("Store: %v", err)
		}
		got, err := store.Get(context.Background(), "key-1")
		if err != nil {
			t.Fatalf("expired grant not readable: %v", err)
		}
		if got == nil || got.Key != "key-1" {
			t.Fatalf("Get(expired) = %v, want the stored grant", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newPersistedGrant("expired", "subject-1")
		expired.Expiration = &fixedExpired
		alive := newPersistedGrant("alive", "subject-1")
		alive.Expiration = &fixedAlive
		boundary := newPersistedGrant("boundary", "subject-1")
		boundary.Expiration = &fixedNow
		noExpiry := newPersistedGrant("no-expiry", "subject-1")
		for _, g := range []*models.PersistedGrant{expired, alive, boundary, noExpiry} {
			if err := store.Store(context.Background(), g); err != nil {
				t.Fatalf("Store %s: %v", g.Key, err)
			}
		}
		count, err := store.RemoveExpired(context.Background(), fixedNow)
		if err != nil {
			t.Fatalf("RemoveExpired: %v", err)
		}
		if count != 1 {
			t.Fatalf("RemoveExpired count = %d, want 1", count)
		}
		if _, err := store.Get(context.Background(), "expired"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired grant still present: %v", err)
		}
		if _, err := store.Get(context.Background(), "alive"); err != nil {
			t.Fatalf("alive grant removed: %v", err)
		}
		if _, err := store.Get(context.Background(), "boundary"); err != nil {
			t.Fatalf("boundary grant removed: %v", err)
		}
		if _, err := store.Get(context.Background(), "no-expiry"); err != nil {
			t.Fatalf("grant without expiration removed: %v", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc7009 (token revocation
	// is a host-driven removal by subject and client; the store must remove
	// exactly the matching records).
	mustCase(t, "GetAllFiltersExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		subj1 := newPersistedGrant("key-a", "subject-1")
		subj1.ClientId = "client-a"
		subj1.Type = "refresh_token"
		subj2 := newPersistedGrant("key-b", "subject-2")
		subj2.ClientId = "client-b"
		subj2.Type = "authorization_code"
		for _, g := range []*models.PersistedGrant{subj1, subj2} {
			if err := store.Store(context.Background(), g); err != nil {
				t.Fatalf("Store: %v", err)
			}
		}
		got, err := store.GetAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: "subject-1"})
		if err != nil {
			t.Fatalf("GetAll: %v", err)
		}
		if len(got) != 1 || got[0] == nil || got[0].Key != "key-a" {
			t.Fatalf("GetAll(subject-1) = %v, want only key-a", got)
		}
		got, err = store.GetAll(context.Background(), &storage.PersistedGrantFilter{ClientId: "client-b"})
		if err != nil {
			t.Fatalf("GetAll: %v", err)
		}
		if len(got) != 1 || got[0] == nil || got[0].Key != "key-b" {
			t.Fatalf("GetAll(client-b) = %v, want only key-b", got)
		}
	})
	mustCase(t, "RemoveDeletesByKey", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.Store(context.Background(), newPersistedGrant("key-1", "subject-1")); err != nil {
			t.Fatalf("Store: %v", err)
		}
		if err := store.Remove(context.Background(), "key-1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		_, err := store.Get(context.Background(), "key-1")
		expectNotFound(t, err)
	})
	mustCase(t, "RemoveAllRevokesByFilter", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		match := newPersistedGrant("key-a", "subject-1")
		match.ClientId = "client-a"
		match.SessionId = "session-1"
		other := newPersistedGrant("key-b", "subject-2")
		other.ClientId = "client-b"
		other.SessionId = "session-1"
		for _, g := range []*models.PersistedGrant{match, other} {
			if err := store.Store(context.Background(), g); err != nil {
				t.Fatalf("Store: %v", err)
			}
		}
		filter := &storage.PersistedGrantFilter{SubjectId: "subject-1", ClientId: "client-a"}
		if err := store.RemoveAll(context.Background(), filter); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		if _, err := store.Get(context.Background(), "key-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("matching grant still present: %v", err)
		}
		if _, err := store.Get(context.Background(), "key-b"); err != nil {
			t.Fatalf("non-matching grant removed: %v", err)
		}
	})
	// The client deletion cascade revokes a client's persisted grants with a
	// filter that sets only ClientId.
	mustCase(t, "RemoveAllByClientOnly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		target1 := newPersistedGrant("target-1", "subject-1")
		target1.ClientId = "client-a"
		target2 := newPersistedGrant("target-2", "subject-1")
		target2.ClientId = "client-a"
		target2.SessionId = "session-x"
		target2.Type = "authorization_code"
		otherSubject := newPersistedGrant("target-other-subject", "subject-2")
		otherSubject.ClientId = "client-a"
		otherClient := newPersistedGrant("keep-other-client", "subject-1")
		otherClient.ClientId = "client-b"
		otherBoth := newPersistedGrant("keep-other-both", "subject-2")
		otherBoth.ClientId = "client-b"
		assertRemoveAllExactly(t, store,
			&storage.PersistedGrantFilter{ClientId: "client-a"},
			[]*models.PersistedGrant{target1, target2, otherSubject},
			[]*models.PersistedGrant{otherClient, otherBoth})
	})
	// The revocation on a session subject change revokes a session's
	// persisted grants with a filter that sets only SessionId.
	mustCase(t, "RemoveAllBySessionOnly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		target1 := newPersistedGrant("target-1", "subject-1")
		target1.SessionId = "session-a"
		target2 := newPersistedGrant("target-2", "subject-1")
		target2.SessionId = "session-a"
		target2.Type = "authorization_code"
		otherSubjectClient := newPersistedGrant("target-other-subject-client", "subject-2")
		otherSubjectClient.ClientId = "client-b"
		otherSubjectClient.SessionId = "session-a"
		otherSession := newPersistedGrant("keep-other-session", "subject-1")
		otherSession.SessionId = "session-b"
		noSession := newPersistedGrant("keep-no-session", "subject-1")
		assertRemoveAllExactly(t, store,
			&storage.PersistedGrantFilter{SessionId: "session-a"},
			[]*models.PersistedGrant{target1, target2, otherSubjectClient},
			[]*models.PersistedGrant{otherSession, noSession})
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc7009 (revocation). The
	// host revokes every grant of a user through
	// PersistedGrantService.RemoveAllGrantsAsync(ctx, subjectId, "", ""),
	// which reaches the store as a filter that sets only SubjectId. Every
	// grant of that subject goes, whatever its client, session or type; the
	// grants of another subject stay, even under the same client and session.
	mustCase(t, "RemoveAllBySubjectOnly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		target1 := newPersistedGrant("target-1", "subject-1")
		target1.ClientId = "client-a"
		target1.SessionId = "session-a"
		target2 := newPersistedGrant("target-2", "subject-1")
		target2.ClientId = "client-b"
		target2.Type = "authorization_code"
		target3 := newPersistedGrant("target-3", "subject-1")
		target3.ClientId = "client-a"
		otherSubjectSame := newPersistedGrant("keep-other-subject-same-client-session", "subject-2")
		otherSubjectSame.ClientId = "client-a"
		otherSubjectSame.SessionId = "session-a"
		otherSubjectClient := newPersistedGrant("keep-other-subject-other-client", "subject-2")
		otherSubjectClient.ClientId = "client-c"
		assertRemoveAllExactly(t, store,
			&storage.PersistedGrantFilter{SubjectId: "subject-1"},
			[]*models.PersistedGrant{target1, target2, target3},
			[]*models.PersistedGrant{otherSubjectSame, otherSubjectClient})
	})
	// The host revokes what a user granted one client through
	// PersistedGrantService.RemoveAllGrantsAsync(ctx, subjectId, clientId, ""),
	// which sets SubjectId and ClientId. Each kept grant differs from the
	// removed ones in one of the two only, so a store that leaves out either
	// condition is caught.
	mustCase(t, "RemoveAllBySubjectAndClient", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		target := newPersistedGrant("target", "subject-1")
		target.ClientId = "client-a"
		targetInSession := newPersistedGrant("target-session", "subject-1")
		targetInSession.ClientId = "client-a"
		targetInSession.SessionId = "session-a"
		targetInSession.Type = "authorization_code"
		otherClient := newPersistedGrant("keep-other-client", "subject-1")
		otherClient.ClientId = "client-b"
		otherSubject := newPersistedGrant("keep-other-subject", "subject-2")
		otherSubject.ClientId = "client-a"
		assertRemoveAllExactly(t, store,
			&storage.PersistedGrantFilter{SubjectId: "subject-1", ClientId: "client-a"},
			[]*models.PersistedGrant{target, targetInSession},
			[]*models.PersistedGrant{otherClient, otherSubject})
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.PersistedGrantStore, key, subjectId string) error {
				grant := newPersistedGrant(key, subjectId)
				grant.ClientId = "client-a"
				return store.Store(context.Background(), grant)
			},
			func(store storage.PersistedGrantStore, key, _ string) error {
				_, err := store.Get(context.Background(), key)
				return err
			},
			map[string]func(storage.PersistedGrantStore, string) error{
				"RemoveAll by subject": func(store storage.PersistedGrantStore, subjectId string) error {
					return store.RemoveAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: subjectId})
				},
				"RemoveAll by subject and client": func(store storage.PersistedGrantStore, subjectId string) error {
					return store.RemoveAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: subjectId, ClientId: "client-a"})
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.PersistedGrantStore, key, clientId string) error {
				grant := newPersistedGrant(key, "subject-1")
				grant.ClientId = clientId
				return store.Store(context.Background(), grant)
			},
			func(store storage.PersistedGrantStore, key, _ string) error {
				_, err := store.Get(context.Background(), key)
				return err
			},
			map[string]func(storage.PersistedGrantStore, string) error{
				"RemoveAll by subject and client": func(store storage.PersistedGrantStore, clientId string) error {
					return store.RemoveAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: "subject-1", ClientId: clientId})
				},
			})
	})
	cfg.mayCase(t, "CombinedFilter", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		subj1 := newPersistedGrant("key-a", "subject-1")
		subj1.ClientId = "client-a"
		subj1.Type = "refresh_token"
		subj2 := newPersistedGrant("key-b", "subject-1")
		subj2.ClientId = "client-b"
		subj2.Type = "refresh_token"
		for _, g := range []*models.PersistedGrant{subj1, subj2} {
			if err := store.Store(context.Background(), g); err != nil {
				t.Fatalf("Store: %v", err)
			}
		}
		got, err := store.GetAll(context.Background(), &storage.PersistedGrantFilter{
			SubjectId: "subject-1",
			ClientId:  "client-a",
			Type:      "refresh_token",
		})
		if err != nil {
			t.Fatalf("GetAll: %v", err)
		}
		if len(got) != 1 || got[0] == nil || got[0].Key != "key-a" {
			t.Fatalf("combined GetAll = %v, want only key-a", got)
		}
	})
	// Every condition a filter sets has to hold: a store that ignores one in
	// some combination returns or removes grants of another user or client.
	cfg.mayCase(t, "EveryFilterCombinationMatchesExactly", func(t *testing.T) {
		t.Parallel()
		expectEveryFilterCombination(t, newStore())
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.PersistedGrantStore) {
			grant := newPersistedGrant("key-1", "subject-1")
			_ = store.Store(context.Background(), grant)
			_, _ = store.Get(context.Background(), "key-1")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.Remove(context.Background(), "key-1")
		})
	})
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.Store(context.Background(), newPersistedGrant("key-1", "subject-1")); err != nil {
			t.Fatalf("Store: %v", err)
		}
		if err := store.Remove(context.Background(), "missing"); err != nil {
			t.Fatalf("Remove(missing) = %v, want nil", err)
		}
		if err := store.Remove(context.Background(), "key-1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.Remove(context.Background(), "key-1"); err != nil {
			t.Fatalf("Remove(already removed) = %v, want nil", err)
		}
	})
	runRoundTrips(t, cfg, newStore, persistedGrantRoundTrips)
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// The conditions of a persisted grant filter, as bits of a combination.
const (
	filterSubject = 1 << iota
	filterSession
	filterClient
	filterClients
	filterType
	filterTypes
	filterCombinations
)

// expectEveryFilterCombination queries and removes grants with every
// combination of the conditions. One grant meets all of them, and each of the
// others fails the conditions listed for it.
func expectEveryFilterCombination(t testing.TB, store storage.PersistedGrantStore) {
	t.Helper()
	fails := map[string]int{
		"all":               0,
		"other-subject":     filterSubject,
		"other-session":     filterSession,
		"listed-client":     filterClient,
		"unlisted-client":   filterClient | filterClients,
		"listed-type":       filterType,
		"unlisted-type":     filterType | filterTypes,
		"nothing-in-common": filterCombinations - 1,
	}
	grant := func(key string) *models.PersistedGrant {
		grant := newPersistedGrant(key, "subject-1")
		grant.SessionId, grant.ClientId, grant.Type = "session-1", "client-a", "type-a"
		failed := fails[key]
		if failed&filterSubject != 0 {
			grant.SubjectId = "subject-2"
		}
		if failed&filterSession != 0 {
			grant.SessionId = "session-2"
		}
		switch {
		case failed&filterClients != 0:
			grant.ClientId = "client-c"
		case failed&filterClient != 0:
			grant.ClientId = "client-b"
		}
		switch {
		case failed&filterTypes != 0:
			grant.Type = "type-c"
		case failed&filterType != 0:
			grant.Type = "type-b"
		}
		return grant
	}
	keys := slices.Sorted(maps.Keys(fails))
	for _, key := range keys {
		expectNoError(t, "Store "+key, store.Store(context.Background(), grant(key)))
	}
	for combination := 1; combination < filterCombinations; combination++ {
		var filter storage.PersistedGrantFilter
		if combination&filterSubject != 0 {
			filter.SubjectId = "subject-1"
		}
		if combination&filterSession != 0 {
			filter.SessionId = "session-1"
		}
		if combination&filterClient != 0 {
			filter.ClientId = "client-a"
		}
		if combination&filterClients != 0 {
			filter.ClientIds = []string{"client-a", "client-b"}
		}
		if combination&filterType != 0 {
			filter.Type = "type-a"
		}
		if combination&filterTypes != 0 {
			filter.Types = []string{"type-a", "type-b"}
		}
		var want []string
		for _, key := range keys {
			if fails[key]&combination == 0 {
				want = append(want, key)
			}
		}

		listed, err := store.GetAll(context.Background(), &filter)
		if err != nil {
			t.Fatalf("GetAll(%+v): %v", filter, err)
		}
		got := make([]string, 0, len(listed))
		for _, grant := range listed {
			expectRecord(t, grant)
			got = append(got, grant.Key)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("GetAll(%+v) = %v, want %v", filter, got, want)
		}

		if err := store.RemoveAll(context.Background(), &filter); err != nil {
			t.Fatalf("RemoveAll(%+v): %v", filter, err)
		}
		for _, key := range keys {
			_, err := store.Get(context.Background(), key)
			switch removed := slices.Contains(want, key); {
			case !removed && err != nil:
				t.Fatalf("RemoveAll(%+v) removed the grant %s that does not match: %v", filter, key, err)
			case removed && !errors.Is(err, storage.ErrNotFound):
				t.Fatalf("RemoveAll(%+v) kept the matching grant %s: %v", filter, key, err)
			case removed:
				expectNoError(t, "Store "+key+" again", store.Store(context.Background(), grant(key)))
			}
		}
	}
}

// assertRemoveAllExactly stores the removed and kept grants, calls RemoveAll
// with filter, and checks that every removed grant is gone and every kept
// grant is still readable.
func assertRemoveAllExactly(t *testing.T, store storage.PersistedGrantStore, filter *storage.PersistedGrantFilter, removed, kept []*models.PersistedGrant) {
	t.Helper()
	for _, g := range append(slices.Clone(removed), kept...) {
		if err := store.Store(context.Background(), g); err != nil {
			t.Fatalf("Store %s: %v", g.Key, err)
		}
	}
	if err := store.RemoveAll(context.Background(), filter); err != nil {
		t.Fatalf("RemoveAll(%+v): %v", *filter, err)
	}
	for _, g := range removed {
		if _, err := store.Get(context.Background(), g.Key); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("matching grant %s still present after RemoveAll(%+v): %v", g.Key, *filter, err)
		}
	}
	for _, g := range kept {
		if _, err := store.Get(context.Background(), g.Key); err != nil {
			t.Fatalf("non-matching grant %s removed by RemoveAll(%+v): %v", g.Key, *filter, err)
		}
	}
}

func newPersistedGrant(key, subject string) *models.PersistedGrant {
	return &models.PersistedGrant{
		Key:          key,
		Type:         "refresh_token",
		SubjectId:    subject,
		ClientId:     "client",
		CreationTime: fixedNow,
		Expiration:   &fixedAlive,
		Data:         []byte("payload"),
	}
}
