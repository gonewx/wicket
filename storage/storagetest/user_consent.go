// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// RunUserConsentStoreSuite runs the conformance suite for a
// storage.UserConsentStore. newStore must return a fresh empty store on each
// call.
func RunUserConsentStoreSuite(t *testing.T, newStore func() storage.UserConsentStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.GetUserConsent(cancelledContext(), "absent-subject", "client-a")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		consent := newConsent("subject-1", "client-a")
		err := store.StoreUserConsent(cancelledContext(), consent)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.GetUserConsent(context.Background(), "subject-1", "client-a")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetUserConsent(context.Background(), "absent-subject", "client-a")
		if got != nil {
			t.Fatalf("Get(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "EmptyListReturnsEmptySlice", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetAllUserConsents(context.Background(), "absent-subject")
		if err != nil {
			t.Fatalf("GetAllUserConsents: %v", err)
		}
		expectEmptySlice(t, got)
	})
	mustCase(t, "UpsertReplacesBySubjectClient", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newConsent("subject-1", "client-a")
		first.Scopes = []string{"scope-1"}
		if err := store.StoreUserConsent(context.Background(), first); err != nil {
			t.Fatalf("first store: %v", err)
		}
		second := newConsent("subject-1", "client-a")
		second.Scopes = []string{"scope-2"}
		if err := store.StoreUserConsent(context.Background(), second); err != nil {
			t.Fatalf("second store: %v", err)
		}
		got, err := store.GetUserConsent(context.Background(), "subject-1", "client-a")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		expectRecord(t, got)
		if len(got.Scopes) != 1 || got.Scopes[0] != "scope-2" {
			t.Fatalf("stored Scopes = %v, want [scope-2]", got.Scopes)
		}
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		consent := newConsent("subject-1", "client-a")
		consent.Expiration = &fixedExpired
		if err := store.StoreUserConsent(context.Background(), consent); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.GetUserConsent(context.Background(), "subject-1", "client-a")
		if err != nil {
			t.Fatalf("expired consent not readable: %v", err)
		}
		if got == nil || got.ClientId != "client-a" {
			t.Fatalf("Get(expired) = %v, want the stored consent", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newConsent("subject-1", "client-a")
		expired.Expiration = &fixedExpired
		alive := newConsent("subject-2", "client-a")
		alive.Expiration = &fixedAlive
		boundary := newConsent("subject-3", "client-a")
		boundary.Expiration = &fixedNow
		noExpiry := newConsent("subject-4", "client-a")
		for _, c := range []*models.Consent{expired, alive, boundary, noExpiry} {
			if err := store.StoreUserConsent(context.Background(), c); err != nil {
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
		if _, err := store.GetUserConsent(context.Background(), "subject-1", "client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired consent still present: %v", err)
		}
		if _, err := store.GetUserConsent(context.Background(), "subject-2", "client-a"); err != nil {
			t.Fatalf("alive consent removed: %v", err)
		}
		if _, err := store.GetUserConsent(context.Background(), "subject-3", "client-a"); err != nil {
			t.Fatalf("boundary consent removed: %v", err)
		}
		if _, err := store.GetUserConsent(context.Background(), "subject-4", "client-a"); err != nil {
			t.Fatalf("consent without expiration removed: %v", err)
		}
	})
	mustCase(t, "ListReturnsSubjectConsents", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for _, c := range []*models.Consent{
			newConsent("subject-1", "client-a"),
			newConsent("subject-1", "client-b"),
			newConsent("subject-2", "client-a"),
		} {
			if err := store.StoreUserConsent(context.Background(), c); err != nil {
				t.Fatalf("store: %v", err)
			}
		}
		got, err := store.GetAllUserConsents(context.Background(), "subject-1")
		if err != nil {
			t.Fatalf("GetAllUserConsents: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("GetAllUserConsents(subject-1) len = %d, want 2", len(got))
		}
		clients := map[string]bool{}
		for _, c := range got {
			expectRecord(t, c)
			clients[c.ClientId] = true
		}
		if !clients["client-a"] || !clients["client-b"] {
			t.Fatalf("GetAllUserConsents(subject-1) clients = %v, want client-a and client-b", clients)
		}
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.UserConsentStore) {
			_ = store.StoreUserConsent(context.Background(), newConsent("subject-1", "client-a"))
			_, _ = store.GetUserConsent(context.Background(), "subject-1", "client-a")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.RemoveUserConsent(context.Background(), "subject-1", "client-a")
		})
	})
	mustCase(t, "RemoveByClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for _, c := range []*models.Consent{
			newConsent("subject-1", "client-a"),
			newConsent("subject-2", "client-a"),
			newConsent("subject-1", "client-b"),
		} {
			if err := store.StoreUserConsent(context.Background(), c); err != nil {
				t.Fatalf("store: %v", err)
			}
		}
		count, err := store.RemoveUserConsentsByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 2)
		for _, subject := range []string{"subject-1", "subject-2"} {
			_, err := store.GetUserConsent(context.Background(), subject, "client-a")
			expectNotFound(t, err)
		}
		if _, err := store.GetUserConsent(context.Background(), "subject-1", "client-b"); err != nil {
			t.Fatalf("other client consent removed: %v", err)
		}
		count, err = store.RemoveUserConsentsByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySubjectIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectConsents(t, store)
		count, err := store.RemoveUserConsentsBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 2)
		expectConsents(t, store,
			[][2]string{{"subject-1", "client-a"}, {"subject-1", "client-b"}},
			[][2]string{{"subject-2", "client-a"}})
		count, err = store.RemoveUserConsentsBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySubjectAndClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectConsents(t, store)
		if err := store.RemoveUserConsent(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("RemoveUserConsent: %v", err)
		}
		expectConsents(t, store,
			[][2]string{{"subject-1", "client-a"}},
			[][2]string{{"subject-1", "client-b"}, {"subject-2", "client-a"}})
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.UserConsentStore, _, subjectId string) error {
				return store.StoreUserConsent(context.Background(), newConsent(subjectId, "client-a"))
			},
			func(store storage.UserConsentStore, _, subjectId string) error {
				_, err := store.GetUserConsent(context.Background(), subjectId, "client-a")
				return err
			},
			map[string]func(storage.UserConsentStore, string) error{
				"RemoveUserConsentsBySubject": func(store storage.UserConsentStore, subjectId string) error {
					_, err := store.RemoveUserConsentsBySubject(context.Background(), subjectId)
					return err
				},
				"RemoveUserConsent": func(store storage.UserConsentStore, subjectId string) error {
					return store.RemoveUserConsent(context.Background(), subjectId, "client-a")
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.UserConsentStore, _, clientId string) error {
				return store.StoreUserConsent(context.Background(), newConsent("subject-1", clientId))
			},
			func(store storage.UserConsentStore, _, clientId string) error {
				_, err := store.GetUserConsent(context.Background(), "subject-1", clientId)
				return err
			},
			map[string]func(storage.UserConsentStore, string) error{
				"RemoveUserConsent": func(store storage.UserConsentStore, clientId string) error {
					return store.RemoveUserConsent(context.Background(), "subject-1", clientId)
				},
			})
	})
	mustCase(t, "ScopedRemoveEmptyArgumentMatchesNothing", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreUserConsent(context.Background(), newConsent("subject-1", "")); err != nil {
			t.Fatalf("store: %v", err)
		}
		count, err := store.RemoveUserConsentsByClient(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		if _, err := store.GetUserConsent(context.Background(), "subject-1", ""); err != nil {
			t.Fatalf("consent with empty client removed by empty argument: %v", err)
		}
		if err := store.StoreUserConsent(context.Background(), newConsent("", "client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		count, err = store.RemoveUserConsentsBySubject(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		expectConsents(t, store, nil, [][2]string{{"subject-1", ""}, {"", "client-a"}})
	})
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreUserConsent(context.Background(), newConsent("subject-1", "client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveUserConsent(context.Background(), "absent-subject", "client-a"); err != nil {
			t.Fatalf("Remove(missing) = %v, want nil", err)
		}
		if err := store.RemoveUserConsent(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.RemoveUserConsent(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("Remove(already removed) = %v, want nil", err)
		}
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.UserConsentStore) {
			_ = store.StoreUserConsent(context.Background(), newConsent("subject-1", "client-a"))
			_, _ = store.RemoveUserConsentsByClient(context.Background(), "client-a")
			_ = store.StoreUserConsent(context.Background(), newConsent("subject-1", "client-a"))
			_, _ = store.RemoveUserConsentsBySubject(context.Background(), "subject-1")
		})
	})
	runRoundTrips(t, cfg, newStore, userConsentRoundTrips)
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// storeSubjectConsents stores consents of subject-1 for two clients and one of
// subject-2 for the first of them.
func storeSubjectConsents(t *testing.T, store storage.UserConsentStore) {
	t.Helper()
	for _, pair := range [][2]string{{"subject-1", "client-a"}, {"subject-1", "client-b"}, {"subject-2", "client-a"}} {
		if err := store.StoreUserConsent(context.Background(), newConsent(pair[0], pair[1])); err != nil {
			t.Fatalf("store %v: %v", pair, err)
		}
	}
}

// expectConsents checks that the consents of the removed subject and client
// pairs miss and that those of the kept pairs are still readable.
func expectConsents(t *testing.T, store storage.UserConsentStore, removed, kept [][2]string) {
	t.Helper()
	for _, pair := range removed {
		if _, err := store.GetUserConsent(context.Background(), pair[0], pair[1]); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Get(%v) after the removal = %v, want ErrNotFound", pair, err)
		}
	}
	for _, pair := range kept {
		if _, err := store.GetUserConsent(context.Background(), pair[0], pair[1]); err != nil {
			t.Fatalf("consent %v outside the scope removed: %v", pair, err)
		}
	}
}

func newConsent(subjectId, clientId string) *models.Consent {
	return &models.Consent{
		SubjectId:    subjectId,
		ClientId:     clientId,
		Scopes:       []string{"openid", "profile"},
		CreationTime: fixedNow,
		Expiration:   &fixedAlive,
	}
}

// checkConsentScopesAndTimes also covers the user and the client of a consent,
// which are its key.
func checkConsentScopesAndTimes(t testing.TB, store storage.UserConsentStore) {
	created := fixedNow.Add(-90 * time.Second)
	expiration := fixedNow.Add(5 * time.Minute)
	withExpiry := newConsent("subject-1", "client-a")
	withExpiry.Scopes = []string{"openid", "api2", "profile"}
	withExpiry.CreationTime = created
	withExpiry.Expiration = &expiration
	noExpiry := newConsent("subject-2", "client-a")
	noExpiry.Scopes = []string{"profile", "openid"}
	noExpiry.CreationTime = created
	noExpiry.Expiration = nil
	for _, c := range []*models.Consent{withExpiry, noExpiry} {
		if err := store.StoreUserConsent(context.Background(), c); err != nil {
			t.Fatalf("store: %v", err)
		}
	}
	got, err := store.GetUserConsent(context.Background(), "subject-1", "client-a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	expectRecord(t, got)
	if !slices.Equal(got.Scopes, []string{"openid", "api2", "profile"}) {
		t.Fatalf("Scopes = %v, want [openid api2 profile]", got.Scopes)
	}
	if !got.CreationTime.Equal(created) {
		t.Fatalf("CreationTime = %v, want %v", got.CreationTime, created)
	}
	if got.Expiration == nil || !got.Expiration.Equal(expiration) {
		t.Fatalf("Expiration = %v, want %v", got.Expiration, expiration)
	}
	got, err = store.GetUserConsent(context.Background(), "subject-2", "client-a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	expectRecord(t, got)
	if !slices.Equal(got.Scopes, []string{"profile", "openid"}) {
		t.Fatalf("Scopes = %v, want [profile openid]", got.Scopes)
	}
	if !got.CreationTime.Equal(created) {
		t.Fatalf("CreationTime = %v, want %v", got.CreationTime, created)
	}
	if got.Expiration != nil {
		t.Fatalf("Expiration = %v, want nil", got.Expiration)
	}
	for _, consent := range []*models.Consent{withExpiry, noExpiry} {
		expectConsentFields(t, store, "after store", consent, consentFields.of("ScopesAndTimesRoundTrip"))
	}
}
