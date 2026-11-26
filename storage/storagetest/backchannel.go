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
		approved := *read
		approved.Status = models.BackchannelAuthenticationRequestStatusApproved
		if err := store.UpdateBackchannelAuthenticationRequest(context.Background(), "req-1", &approved, read.Version); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "req-1")
		if err != nil {
			t.Fatalf("Find after update: %v", err)
		}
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
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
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
	if got.Status != status || got.BindingMessage != bindingMessage || got.Version != version {
		t.Fatalf("Find(%s) = status %q, binding message %q, version %d; want %q, %q, %d", requestID, got.Status, got.BindingMessage, got.Version, status, bindingMessage, version)
	}
}
