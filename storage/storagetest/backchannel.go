// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// RunBackchannelAuthenticationRequestStoreSuite runs the conformance suite
// for a storage.BackchannelAuthenticationRequestStore. newStore must return a
// fresh empty store on each call.
func RunBackchannelAuthenticationRequestStoreSuite(t *testing.T, newStore func() storage.BackchannelAuthenticationRequestStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.FindBackchannelAuthenticationRequest(cancelledContext(), "missing")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		req := newBackchannelRequest("client-a")
		err := store.StoreBackchannelAuthenticationRequest(cancelledContext(), "req-1", req)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "missing")
		if got != nil {
			t.Fatalf("Find(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "DuplicateRequestIdRejected", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newBackchannelRequest("client-a")
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", first); err != nil {
			t.Fatalf("first store: %v", err)
		}
		second := newBackchannelRequest("client-b")
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", second); !errors.Is(err, storage.ErrDuplicateHandle) {
			t.Fatalf("second store error = %v, want ErrDuplicateHandle", err)
		}
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		if err != nil {
			t.Fatalf("Find after collision: %v", err)
		}
		expectRecord(t, got)
		if got.ClientId != "client-a" {
			t.Fatalf("stored ClientId = %q, want original %q", got.ClientId, "client-a")
		}
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		req := newBackchannelRequest("client-a")
		req.ExpirationTime = fixedExpired
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", req); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		if err != nil {
			t.Fatalf("expired request not readable: %v", err)
		}
		if got == nil || got.ClientId != "client-a" {
			t.Fatalf("Find(expired) = %v, want the stored request", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newBackchannelRequest("client-a")
		expired.ExpirationTime = fixedExpired
		alive := newBackchannelRequest("client-b")
		alive.ExpirationTime = fixedAlive
		boundary := newBackchannelRequest("client-c")
		boundary.ExpirationTime = fixedNow
		noExpiry := newBackchannelRequest("client-d")
		noExpiry.ExpirationTime = time.Time{}
		for _, r := range []*models.BackchannelAuthenticationRequest{expired, alive, boundary, noExpiry} {
			if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-"+r.ClientId, r); err != nil {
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
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired request still present: %v", err)
		}
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-client-b"); err != nil {
			t.Fatalf("alive request removed: %v", err)
		}
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-client-c"); err != nil {
			t.Fatalf("boundary request removed: %v", err)
		}
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-client-d"); err != nil {
			t.Fatalf("request without expiration removed: %v", err)
		}
	})
	// The state machine moves the request through pending/approved/denied
	// and consumed; the store must replace the record on update and the new
	// state must be readable back. The writer updates a copy of the record it
	// read, carrying the version it read.
	mustCase(t, "StateMigrationUpdatesReadBack", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		pending := newBackchannelRequest("client-a")
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", pending); err != nil {
			t.Fatalf("store: %v", err)
		}
		read, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		if err != nil {
			t.Fatalf("Find before update: %v", err)
		}
		expectRecord(t, read)
		approved := *read
		approved.Status = models.BackchannelAuthenticationRequestStatusApproved
		if err := store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", &approved, read.Version); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		if err != nil {
			t.Fatalf("Find after update: %v", err)
		}
		expectRecord(t, got)
		if got.Status != models.BackchannelAuthenticationRequestStatusApproved {
			t.Fatalf("stored Status = %q, want %q", got.Status, models.BackchannelAuthenticationRequestStatusApproved)
		}
	})
	// Derived from: OpenID Connect CIBA Core 1.0, sections 5, 10.1 and 11.
	// While a request is pending the client polls the token endpoint and the
	// provider records each poll; the user's decision moves the request out
	// of pending, and an approved request is redeemed for tokens exactly
	// once. Each of these is a read-modify-write of one record, so the port
	// guards the replacement with the version the writer read (the
	// optimistic concurrency rule the storage package states for such
	// updates): a store writes version 1 and writes it back to the caller,
	// each successful update moves it one step forward and is written back,
	// a stale version is refused with ErrVersionConflict without touching
	// the record, and a request id that is not stored is refused with
	// ErrNotFound without creating one.
	mustCase(t, "UpdateVersionGuarded", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		initial := newBackchannelRequest("client-a")
		initial.Version = 7
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", initial); err != nil {
			t.Fatalf("store: %v", err)
		}
		if initial.Version != 1 {
			t.Fatalf("caller's Version after store = %d, want 1 written back", initial.Version)
		}
		expectBackchannelRecord(t, store, "req-1", models.BackchannelAuthenticationRequestStatusPending, "", 1)

		first := newBackchannelRequest("client-a")
		first.Status = models.BackchannelAuthenticationRequestStatusApproved
		first.BindingMessage = "first decision"
		if err := store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", first, 1); err != nil {
			t.Fatalf("update with the stored version: %v", err)
		}
		if first.Version != 2 {
			t.Fatalf("caller's Version after update = %d, want 2 written back", first.Version)
		}
		expectBackchannelRecord(t, store, "req-1", models.BackchannelAuthenticationRequestStatusApproved, "first decision", 2)

		stale := newBackchannelRequest("client-a")
		stale.Status = models.BackchannelAuthenticationRequestStatusDenied
		stale.BindingMessage = "stale decision"
		err := store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", stale, 1)
		if !errors.Is(err, storage.ErrVersionConflict) {
			t.Fatalf("update with a stale version = %v, want ErrVersionConflict", err)
		}
		expectBackchannelRecord(t, store, "req-1", models.BackchannelAuthenticationRequestStatusApproved, "first decision", 2)

		err = store.UpdateBackchannelAuthenticationRequest(context.Background(), "missing", newBackchannelRequest("client-a"), 1)
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("update of a missing request id = %v, want ErrNotFound", err)
		}
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "missing"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Find(missing) after update = %v, want ErrNotFound", err)
		}
	})
	// Derived from: OpenID Connect CIBA Core 1.0, sections 5 and 11. An
	// approved auth_req_id is exchanged for tokens once. Concurrent writers
	// that all read the same version (for example two redemptions marking
	// the request consumed) must resolve to exactly one write: the rest fail
	// with ErrVersionConflict and the stored record is the winner's. Each
	// round releases all writers at once from a closed channel; a store that
	// compares the version and writes in separate steps lets more than one
	// through.
	mustCase(t, "ConcurrentUpdatesExactlyOnce", func(t *testing.T) {
		t.Parallel()
		for round := 0; round < takeRounds; round++ {
			store := newStore()
			if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", newBackchannelRequest("client-a")); err != nil {
				t.Fatalf("round %d store: %v", round, err)
			}
			read, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
			if err != nil {
				t.Fatalf("round %d find: %v", round, err)
			}
			expectRecord(t, read)
			expected := read.Version
			start := make(chan struct{})
			errs := make([]error, takeConcurrency)
			var wg sync.WaitGroup
			for i := 0; i < takeConcurrency; i++ {
				write := newBackchannelRequest("client-a")
				write.Status = models.BackchannelAuthenticationRequestStatusConsumed
				write.BindingMessage = "writer-" + strconv.Itoa(i)
				wg.Add(1)
				go func(i int, write *models.BackchannelAuthenticationRequest) {
					defer wg.Done()
					<-start
					errs[i] = store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", write, expected)
				}(i, write)
			}
			close(start)
			wg.Wait()
			winner := -1
			for i, err := range errs {
				switch {
				case err == nil:
					if winner >= 0 {
						t.Fatalf("round %d: writers %d and %d both updated with version %d, want exactly one", round, winner, i, expected)
					}
					winner = i
				case errors.Is(err, storage.ErrVersionConflict):
				default:
					t.Fatalf("round %d writer %d: update error = %v, want nil or ErrVersionConflict", round, i, err)
				}
			}
			if winner < 0 {
				t.Fatalf("round %d: none of %d concurrent updates succeeded, want exactly one", round, takeConcurrency)
			}
			expectBackchannelRecord(t, store, "req-1", models.BackchannelAuthenticationRequestStatusConsumed, "writer-"+strconv.Itoa(winner), expected+1)
		}
	})
	mustCase(t, "RemoveDeletesRequest", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", newBackchannelRequest("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveBackchannelAuthenticationRequest(context.Background(), "req-1"); err != nil {
			t.Fatalf("remove: %v", err)
		}
		_, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		expectNotFound(t, err)
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.BackchannelAuthenticationRequestStore) {
			_ = store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", newBackchannelRequest("client-a"))
			_, _ = store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.RemoveBackchannelAuthenticationRequest(context.Background(), "req-1")
		})
	})
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", newBackchannelRequest("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveBackchannelAuthenticationRequest(context.Background(), "missing"); err != nil {
			t.Fatalf("Remove(missing) = %v, want nil", err)
		}
		if err := store.RemoveBackchannelAuthenticationRequest(context.Background(), "req-1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.RemoveBackchannelAuthenticationRequest(context.Background(), "req-1"); err != nil {
			t.Fatalf("Remove(already removed) = %v, want nil", err)
		}
	})
	mustCase(t, "RemoveBySubjectIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		stored := storeSubjectBackchannelRequests(t, store)
		count, err := store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 7)
		expectBackchannelRequests(t, store, stored,
			[]string{"s1-a-pending", "s1-a-approved", "s1-a-denied", "s1-a-consumed", "s1-a-expired", "s1-a-named-late", "s1-b"},
			[]string{"s2-a", "nobody-a"})
		count, err = store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySubjectAndClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		stored := storeSubjectBackchannelRequests(t, store)
		count, err := store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 6)
		expectBackchannelRequests(t, store, stored,
			[]string{"s1-a-pending", "s1-a-approved", "s1-a-denied", "s1-a-consumed", "s1-a-expired", "s1-a-named-late"},
			[]string{"s1-b", "s2-a", "nobody-a"})
		count, err = store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	// The user of a request is the first sub claim of its principal, as it is
	// after the last update. The SubjectId field usually holds the login hint,
	// for example an email address, and does not identify the user: an adapter
	// that matches on it leaves requests behind and reports success.
	mustCase(t, "RemoveBySubjectUsesPrincipal", func(t *testing.T) {
		t.Parallel()
		for name, remove := range map[string]func(storage.BackchannelAuthenticationRequestStore) (int, error){
			"RemoveBackchannelAuthenticationRequestsBySubject": func(store storage.BackchannelAuthenticationRequestStore) (int, error) {
				return store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "subject-1")
			},
			"RemoveBackchannelAuthenticationRequestsBySubjectAndClient": func(store storage.BackchannelAuthenticationRequestStore) (int, error) {
				return store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", "client-a")
			},
		} {
			store := newStore()
			stored := map[string]*models.BackchannelAuthenticationRequest{}
			put := func(key, subjectIdField string, subjects ...string) {
				data := newSubjectBackchannelRequest("", "client-a")
				data.SubjectId = subjectIdField
				data.Subject = principalOfSubjects(subjects...)
				stored[key] = storeBackchannelRequest(t, store, key, data)
			}
			put("hint-is-an-email", "alice@example.com", "subject-1")
			put("hint-without-a-user", "subject-1")
			put("first-of-two", "subject-1", "subject-1", "subject-2")
			put("second-of-two", "subject-2", "subject-2", "subject-1")
			put("given-to-another", "subject-1", "subject-1")
			stored["given-to-another"] = updateBackchannelRequest(t, store, "given-to-another", newSubjectBackchannelRequest("subject-2", "client-a"))

			t.Log(name)
			count, err := remove(store)
			expectRemovedCount(t, count, err, 2)
			expectBackchannelRequests(t, store, stored,
				[]string{"hint-is-an-email", "first-of-two"},
				[]string{"hint-without-a-user", "second-of-two", "given-to-another"})
		}
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.BackchannelAuthenticationRequestStore, key, subjectId string) error {
				return store.StoreBackchannelAuthenticationRequest(context.Background(), key, newSubjectBackchannelRequest(subjectId, "client-a"))
			},
			func(store storage.BackchannelAuthenticationRequestStore, key, _ string) error {
				_, err := store.FindBackchannelAuthenticationRequest(context.Background(), key)
				return err
			},
			map[string]func(storage.BackchannelAuthenticationRequestStore, string) error{
				"RemoveBackchannelAuthenticationRequestsBySubject": func(store storage.BackchannelAuthenticationRequestStore, subjectId string) error {
					_, err := store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), subjectId)
					return err
				},
				"RemoveBackchannelAuthenticationRequestsBySubjectAndClient": func(store storage.BackchannelAuthenticationRequestStore, subjectId string) error {
					_, err := store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), subjectId, "client-a")
					return err
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.BackchannelAuthenticationRequestStore, key, clientId string) error {
				return store.StoreBackchannelAuthenticationRequest(context.Background(), key, newSubjectBackchannelRequest("subject-1", clientId))
			},
			func(store storage.BackchannelAuthenticationRequestStore, key, _ string) error {
				_, err := store.FindBackchannelAuthenticationRequest(context.Background(), key)
				return err
			},
			map[string]func(storage.BackchannelAuthenticationRequestStore, string) error{
				"RemoveBackchannelAuthenticationRequestsBySubjectAndClient": func(store storage.BackchannelAuthenticationRequestStore, clientId string) error {
					_, err := store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", clientId)
					return err
				},
			})
	})
	mustCase(t, "ScopedRemoveEmptyArgumentMatchesNothing", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		stored := map[string]*models.BackchannelAuthenticationRequest{}
		for key, owner := range map[string][2]string{
			"no-user":   {"", "client-a"},
			"no-client": {"subject-1", ""},
			"no-fields": {"", ""},
		} {
			stored[key] = storeBackchannelRequest(t, store, key, newSubjectBackchannelRequest(owner[0], owner[1]))
		}
		count, err := store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		for _, pair := range emptySubjectClientPairs {
			count, err = store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), pair[0], pair[1])
			expectRemovedCount(t, count, err, 0)
		}
		expectBackchannelRequests(t, store, stored, nil, []string{"no-user", "no-client", "no-fields"})
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.BackchannelAuthenticationRequestStore) {
			_ = store.StoreBackchannelAuthenticationRequest(context.Background(), "req-1", newSubjectBackchannelRequest("subject-1", "client-a"))
			_, _ = store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "subject-1")
			_ = store.StoreBackchannelAuthenticationRequest(context.Background(), "req-2", newSubjectBackchannelRequest("subject-1", "client-a"))
			_, _ = store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", "client-a")
		})
	})
	// The user's decision, a poll or a redemption may be written while the
	// grants of the user are revoked. If such a write brought a removed
	// request back, the client could still redeem it. Every write here keeps
	// the user and the client, so whichever comes first the request is gone in
	// the end, and only one removal counts it. The case only finds a race it
	// provokes: a pass does not prove that the store is free of one.
	cfg.mayCase(t, "UpdateDoesNotRestoreRemoved", func(t *testing.T) {
		t.Parallel()
		for round := range takeRounds {
			store := newStore()
			version := storeBackchannelRequest(t, store, "req-1", newSubjectBackchannelRequest("subject-1", "client-a")).Version
			start := make(chan struct{})
			counts := make([]int, takeConcurrency)
			errs := make([]error, takeConcurrency)
			var wg sync.WaitGroup
			for i := range takeConcurrency {
				wg.Go(func() {
					write := newSubjectBackchannelRequest("subject-1", "client-a")
					<-start
					// Which caller starts first may be the same in every round,
					// so the roles move on with the round.
					switch (i + round) % 4 {
					case 1:
						counts[i], errs[i] = store.RemoveBackchannelAuthenticationRequestsBySubject(context.Background(), "subject-1")
					case 3:
						counts[i], errs[i] = store.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(context.Background(), "subject-1", "client-a")
					default:
						err := store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", write, version)
						if !errors.Is(err, storage.ErrVersionConflict) && !errors.Is(err, storage.ErrNotFound) {
							errs[i] = err
						}
					}
				})
			}
			close(start)
			wg.Wait()
			total := 0
			for i, err := range errs {
				if err != nil {
					t.Fatalf("round %d caller %d: error = %v, want nil, or ErrVersionConflict or ErrNotFound from an update", round, i, err)
				}
				total += counts[i]
			}
			if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1"); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("round %d: Find after concurrent updates and removals = %v, want ErrNotFound", round, err)
			}
			if total != 1 {
				t.Fatalf("round %d: the removals counted the request %d times, want exactly 1", round, total)
			}
		}
	})
	runRoundTrips(t, cfg, newStore, backchannelRoundTrips)
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// storeSubjectBackchannelRequests stores requests of subject-1 for client-a,
// one per status, one that has expired and one whose user is only named when
// it is approved, a request of subject-1 for another client, a request of
// subject-2 and one without a user. It returns them as the store holds them.
func storeSubjectBackchannelRequests(t *testing.T, store storage.BackchannelAuthenticationRequestStore) map[string]*models.BackchannelAuthenticationRequest {
	t.Helper()
	stored := map[string]*models.BackchannelAuthenticationRequest{}
	put := func(key, subjectId, clientId string, change func(*models.BackchannelAuthenticationRequest)) {
		data := newSubjectBackchannelRequest(subjectId, clientId)
		if change != nil {
			change(data)
		}
		stored[key] = storeBackchannelRequest(t, store, key, data)
	}
	for key, status := range map[string]models.BackchannelAuthenticationRequestStatus{
		"s1-a-pending":  models.BackchannelAuthenticationRequestStatusPending,
		"s1-a-approved": models.BackchannelAuthenticationRequestStatusApproved,
		"s1-a-denied":   models.BackchannelAuthenticationRequestStatusDenied,
		"s1-a-consumed": models.BackchannelAuthenticationRequestStatusConsumed,
	} {
		put(key, "subject-1", "client-a", func(data *models.BackchannelAuthenticationRequest) { data.Status = status })
	}
	put("s1-a-expired", "subject-1", "client-a", func(data *models.BackchannelAuthenticationRequest) { data.ExpirationTime = fixedExpired })
	put("s1-a-named-late", "subject-1", "client-a", func(data *models.BackchannelAuthenticationRequest) {
		data.Status = models.BackchannelAuthenticationRequestStatusPending
		data.Subject = nil
	})
	stored["s1-a-named-late"] = updateBackchannelRequest(t, store, "s1-a-named-late", newSubjectBackchannelRequest("subject-1", "client-a"))
	put("s1-b", "subject-1", "client-b", nil)
	put("s2-a", "subject-2", "client-a", nil)
	put("nobody-a", "", "client-a", func(data *models.BackchannelAuthenticationRequest) {
		data.Status = models.BackchannelAuthenticationRequestStatusPending
	})
	return stored
}

// storeBackchannelRequest stores data under requestID and returns a copy of
// the record read back.
func storeBackchannelRequest(t *testing.T, store storage.BackchannelAuthenticationRequestStore, requestID string, data *models.BackchannelAuthenticationRequest) *models.BackchannelAuthenticationRequest {
	t.Helper()
	if err := store.StoreBackchannelAuthenticationRequest(context.Background(), requestID, data); err != nil {
		t.Fatalf("store %s: %v", requestID, err)
	}
	return findBackchannelRequest(t, store, requestID)
}

// updateBackchannelRequest replaces the record stored under requestID by data
// and returns a copy of the record read back.
func updateBackchannelRequest(t *testing.T, store storage.BackchannelAuthenticationRequestStore, requestID string, data *models.BackchannelAuthenticationRequest) *models.BackchannelAuthenticationRequest {
	t.Helper()
	if err := store.UpdateBackchannelAuthenticationRequest(context.Background(), requestID, data, findBackchannelRequest(t, store, requestID).Version); err != nil {
		t.Fatalf("update %s: %v", requestID, err)
	}
	return findBackchannelRequest(t, store, requestID)
}

func findBackchannelRequest(t *testing.T, store storage.BackchannelAuthenticationRequestStore, requestID string) *models.BackchannelAuthenticationRequest {
	t.Helper()
	got, err := store.FindBackchannelAuthenticationRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("Find(%s): %v", requestID, err)
	}
	expectRecord(t, got)
	record := *got
	return &record
}

// expectBackchannelRequests checks that the removed requests miss and that an
// update with the version they had does not create them again, and that the
// kept requests are unchanged.
func expectBackchannelRequests(t *testing.T, store storage.BackchannelAuthenticationRequestStore, stored map[string]*models.BackchannelAuthenticationRequest, removed, kept []string) {
	t.Helper()
	for _, requestID := range removed {
		write := *stored[requestID]
		if err := store.UpdateBackchannelAuthenticationRequest(context.Background(), requestID, &write, stored[requestID].Version); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("update of %s after the removal = %v, want ErrNotFound", requestID, err)
		}
		if _, err := store.FindBackchannelAuthenticationRequest(context.Background(), requestID); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Find(%s) after the removal = %v, want ErrNotFound", requestID, err)
		}
	}
	for _, requestID := range kept {
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), requestID)
		if err != nil {
			t.Fatalf("request %s outside the scope removed: %v", requestID, err)
		}
		expectRecord(t, got)
		want := stored[requestID]
		if got.Version != want.Version || got.Status != want.Status || got.ClientId != want.ClientId || got.GrantSubjectId() != want.GrantSubjectId() {
			t.Fatalf("request %s outside the scope = version %d, status %q, client %q, user %q; want %d, %q, %q, %q", requestID,
				got.Version, got.Status, got.ClientId, got.GrantSubjectId(), want.Version, want.Status, want.ClientId, want.GrantSubjectId())
		}
	}
}

// principalOfSubjects returns a principal with one sub claim per subject, in
// order, or nil when there is none.
func principalOfSubjects(subjectIds ...string) *claims.ClaimsPrincipal {
	if len(subjectIds) == 0 {
		return nil
	}
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims(subjectClaims(subjectIds...)),
	)))
}

// newSubjectBackchannelRequest returns an approved request of subjectId whose
// SubjectId field agrees with its principal. With an empty subjectId it names
// no user in either place.
func newSubjectBackchannelRequest(subjectId, clientId string) *models.BackchannelAuthenticationRequest {
	data := newBackchannelRequest(clientId)
	data.Status = models.BackchannelAuthenticationRequestStatusApproved
	data.SubjectId = subjectId
	data.Subject = subjectPrincipal(subjectId)
	return data
}

func newBackchannelRequest(clientId string) *models.BackchannelAuthenticationRequest {
	return &models.BackchannelAuthenticationRequest{
		RequestId:       "req",
		ClientId:        clientId,
		RequestedScopes: []string{"openid", "profile"},
		Status:          models.BackchannelAuthenticationRequestStatusPending,
		CreationTime:    fixedNow,
		ExpirationTime:  fixedAlive,
	}
}

// expectBackchannelRecord asserts that requestID reads back with the given
// status, binding message and version.
func expectBackchannelRecord(t *testing.T, store storage.BackchannelAuthenticationRequestStore, requestID string, status models.BackchannelAuthenticationRequestStatus, bindingMessage string, version int) {
	t.Helper()
	got, err := store.FindBackchannelAuthenticationRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("Find(%s): %v", requestID, err)
	}
	expectRecord(t, got)
	if got.Status != status || got.BindingMessage != bindingMessage || got.Version != version {
		t.Fatalf("Find(%s) = status %q, binding message %q, version %d; want %q, %q, %d", requestID, got.Status, got.BindingMessage, got.Version, status, bindingMessage, version)
	}
}
