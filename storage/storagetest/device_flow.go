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

// RunDeviceFlowStoreSuite runs the conformance suite for a
// storage.DeviceFlowStore. newStore must return a fresh empty store on each
// call.
func RunDeviceFlowStoreSuite(t *testing.T, newStore func() storage.DeviceFlowStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.FindByUserCode(cancelledContext(), "missing")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		data := newDeviceCode("client-a")
		err := store.StoreDeviceAuthorization(cancelledContext(), "device-1", "user-1", data)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.FindByDeviceCode(context.Background(), "device-1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.FindByUserCode(context.Background(), "missing")
		if got != nil {
			t.Fatalf("FindByUserCode(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
		got, err = store.FindByDeviceCode(context.Background(), "missing")
		if got != nil {
			t.Fatalf("FindByDeviceCode(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "DuplicateCodesRejected", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newDeviceCode("client-a")); err != nil {
			t.Fatalf("first store: %v", err)
		}
		// Same device code, different user code.
		err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-2", newDeviceCode("client-b"))
		if !errors.Is(err, storage.ErrDuplicateHandle) {
			t.Fatalf("duplicate device code error = %v, want ErrDuplicateHandle", err)
		}
		// Different device code, same user code.
		err = store.StoreDeviceAuthorization(context.Background(), "device-2", "user-1", newDeviceCode("client-b"))
		if !errors.Is(err, storage.ErrDuplicateHandle) {
			t.Fatalf("duplicate user code error = %v, want ErrDuplicateHandle", err)
		}
		got, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode after collision: %v", err)
		}
		expectRecord(t, got)
		if got.ClientId != "client-a" {
			t.Fatalf("stored ClientId = %q, want original %q", got.ClientId, "client-a")
		}
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		data := newDeviceCode("client-a")
		data.CreationTime = fixedExpired
		data.Lifetime = 60
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", data); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.FindByDeviceCode(context.Background(), "device-1")
		if err != nil {
			t.Fatalf("expired record not readable: %v", err)
		}
		if got == nil || got.ClientId != "client-a" {
			t.Fatalf("Find(expired) = %v, want the stored record", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newDeviceCode("client-a")
		expired.CreationTime = fixedExpired
		expired.Lifetime = 60
		alive := newDeviceCode("client-b")
		alive.CreationTime = fixedAlive
		alive.Lifetime = 3600
		boundary := newDeviceCode("client-c")
		boundary.CreationTime = fixedNow.Add(-60 * time.Second)
		boundary.Lifetime = 60
		for _, d := range []*models.DeviceCode{expired, alive, boundary} {
			if err := store.StoreDeviceAuthorization(context.Background(), "device-"+d.ClientId, "user-"+d.ClientId, d); err != nil {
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
		if _, err := store.FindByDeviceCode(context.Background(), "device-client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired record still present: %v", err)
		}
		if _, err := store.FindByUserCode(context.Background(), "user-client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired user code still present: %v", err)
		}
		if _, err := store.FindByDeviceCode(context.Background(), "device-client-b"); err != nil {
			t.Fatalf("alive record removed: %v", err)
		}
		if _, err := store.FindByDeviceCode(context.Background(), "device-client-c"); err != nil {
			t.Fatalf("boundary record removed: %v", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.2
	// The device flow uses two codes: the device code is the client's
	// credential, the user code is what the user types into the browser.
	// Both must resolve to the same pending record.
	mustCase(t, "DualCodeLookup", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		data := newDeviceCode("client-a")
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", data); err != nil {
			t.Fatalf("store: %v", err)
		}
		byUser, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode: %v", err)
		}
		expectRecord(t, byUser)
		byDevice, err := store.FindByDeviceCode(context.Background(), "device-1")
		if err != nil {
			t.Fatalf("FindByDeviceCode: %v", err)
		}
		expectRecord(t, byDevice)
		if byUser.ClientId != "client-a" || byDevice.ClientId != "client-a" {
			t.Fatalf("dual lookup mismatch: user=%v device=%v", byUser, byDevice)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.5
	// On completion the codes are discarded; both lookups must miss after
	// removal.
	mustCase(t, "RemoveByDeviceCodeClearsBothCodes", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newDeviceCode("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveByDeviceCode(context.Background(), "device-1"); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if _, err := store.FindByDeviceCode(context.Background(), "device-1"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("device code still present: %v", err)
		}
		if _, err := store.FindByUserCode(context.Background(), "user-1"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("user code still present: %v", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.3 and
	// #section-3.4 (polling sees the authorization state change). The store
	// supports the poll loop by replacing the record under the user code.
	cfg.mayCase(t, "UpdateReadsBackAuthorizedState", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		initial := newDeviceCode("client-a")
		initial.IsAuthorized = false
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", initial); err != nil {
			t.Fatalf("store: %v", err)
		}
		pending, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode before update: %v", err)
		}
		expectRecord(t, pending)
		authorized := newDeviceCode("client-a")
		authorized.IsAuthorized = true
		authorized.AuthorizedScopes = []string{"openid"}
		if err := store.UpdateByUserCode(context.Background(), "user-1", authorized, pending.Version); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode after update: %v", err)
		}
		expectRecord(t, got)
		if !got.IsAuthorized {
			t.Fatal("updated record not authorized")
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.4 and
	// #section-3.5. The user's decision is written under the user code while
	// the device polls with the device code, so the replaced record must be
	// what both lookups return.
	mustCase(t, "UpdateVisibleByDeviceCode", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		initial := newDeviceCode("client-a")
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", initial); err != nil {
			t.Fatalf("store: %v", err)
		}
		updated := newDeviceCode("client-a")
		updated.IsAuthorized = true
		updated.AuthorizedScopes = []string{"openid"}
		updated.RequestedScopes = []string{"openid"}
		updated.SessionId = "session-1"
		updated.Subject = claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
			claims.WithAuthenticationType("test"),
			claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("subject-1"))}),
		)))
		pending, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode before update: %v", err)
		}
		expectRecord(t, pending)
		if err := store.UpdateByUserCode(context.Background(), "user-1", updated, pending.Version); err != nil {
			t.Fatalf("update: %v", err)
		}
		byUser, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode after update: %v", err)
		}
		byDevice, err := store.FindByDeviceCode(context.Background(), "device-1")
		if err != nil {
			t.Fatalf("FindByDeviceCode after update: %v", err)
		}
		for name, got := range map[string]*models.DeviceCode{"FindByUserCode": byUser, "FindByDeviceCode": byDevice} {
			if got == nil {
				t.Fatalf("%s: no record after update", name)
			}
			if !got.IsAuthorized {
				t.Fatalf("%s: IsAuthorized = false after update", name)
			}
			if len(got.AuthorizedScopes) != 1 || got.AuthorizedScopes[0] != "openid" {
				t.Fatalf("%s: AuthorizedScopes = %v, want [openid]", name, got.AuthorizedScopes)
			}
			if len(got.RequestedScopes) != 1 || got.RequestedScopes[0] != "openid" {
				t.Fatalf("%s: RequestedScopes = %v, want [openid]", name, got.RequestedScopes)
			}
			if got.SessionId != "session-1" {
				t.Fatalf("%s: SessionId = %q, want session-1", name, got.SessionId)
			}
			if sub := got.Subject.FindFirst("sub"); sub == nil || sub.Value != "subject-1" {
				t.Fatalf("%s: subject sub = %v, want subject-1", name, sub)
			}
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.3 and
	// #section-3.4. The user approves or denies the request once, and the
	// device's poll must see that single decision. Two decisions that both
	// read the record as pending must not both be written, so the port guards
	// the replacement with the version the writer read (the optimistic
	// concurrency rule the storage package documents for read-modify-write
	// updates): a store writes version 1, each successful update moves it one
	// step forward and is written back to the caller, a stale version is
	// refused with ErrVersionConflict without touching the record, and a user
	// code that is not stored is refused with ErrNotFound without creating
	// one.
	mustCase(t, "UpdateVersionGuarded", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		initial := newDeviceCode("client-a")
		initial.Version = 7
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", initial); err != nil {
			t.Fatalf("store: %v", err)
		}
		if initial.Version != 1 {
			t.Fatalf("caller's Version after store = %d, want 1 written back", initial.Version)
		}
		expectDeviceRecord(t, store, "device-1", "user-1", "", 1)

		first := newDeviceCode("client-a")
		first.Description = "first decision"
		first.IsAuthorized = true
		if err := store.UpdateByUserCode(context.Background(), "user-1", first, 1); err != nil {
			t.Fatalf("update with the stored version: %v", err)
		}
		if first.Version != 2 {
			t.Fatalf("caller's Version after update = %d, want 2 written back", first.Version)
		}
		expectDeviceRecord(t, store, "device-1", "user-1", "first decision", 2)

		stale := newDeviceCode("client-a")
		stale.Description = "stale decision"
		stale.IsAuthorized = true
		err := store.UpdateByUserCode(context.Background(), "user-1", stale, 1)
		if !errors.Is(err, storage.ErrVersionConflict) {
			t.Fatalf("update with a stale version = %v, want ErrVersionConflict", err)
		}
		expectDeviceRecord(t, store, "device-1", "user-1", "first decision", 2)

		err = store.UpdateByUserCode(context.Background(), "missing", newDeviceCode("client-a"), 1)
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("update of a missing user code = %v, want ErrNotFound", err)
		}
		if _, err := store.FindByUserCode(context.Background(), "missing"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("FindByUserCode(missing) after update = %v, want ErrNotFound", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.3 and
	// #section-3.4. Concurrent decisions on one user code that all carry the
	// version they read must resolve to exactly one write: the rest fail
	// with ErrVersionConflict and the stored record is the winner's. Each
	// round releases all writers at once from a closed channel; a store that
	// compares the version and writes in separate steps lets more than one
	// through.
	mustCase(t, "ConcurrentUpdatesExactlyOnce", func(t *testing.T) {
		t.Parallel()
		for round := 0; round < takeRounds; round++ {
			store := newStore()
			if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newDeviceCode("client-a")); err != nil {
				t.Fatalf("round %d store: %v", round, err)
			}
			pending, err := store.FindByUserCode(context.Background(), "user-1")
			if err != nil {
				t.Fatalf("round %d find: %v", round, err)
			}
			expectRecord(t, pending)
			expected := pending.Version
			start := make(chan struct{})
			errs := make([]error, takeConcurrency)
			var wg sync.WaitGroup
			for i := 0; i < takeConcurrency; i++ {
				decision := newDeviceCode("client-a")
				decision.IsAuthorized = true
				decision.Description = "decision-" + strconv.Itoa(i)
				wg.Add(1)
				go func(i int, decision *models.DeviceCode) {
					defer wg.Done()
					<-start
					errs[i] = store.UpdateByUserCode(context.Background(), "user-1", decision, expected)
				}(i, decision)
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
			expectDeviceRecord(t, store, "device-1", "user-1", "decision-"+strconv.Itoa(winner), expected+1)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc8628#section-3.4 and
	// #section-3.5. A device code is exchanged for tokens once; the codes
	// are discarded on that exchange. The exchange is therefore an atomic
	// take: of many simultaneous takes of one device code exactly one
	// obtains the record, the rest miss with ErrNotFound, and afterwards
	// both codes miss. Each round releases all takers at once from a closed
	// channel; a store whose take is a lookup followed by a separate delete
	// lets more than one through. A take of a device code that is not stored
	// misses with (nil, ErrNotFound).
	mustCase(t, "TakeExactlyOnceUnderConcurrency", func(t *testing.T) {
		t.Parallel()
		for round := 0; round < takeRounds; round++ {
			store := newStore()
			if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newDeviceCode("client-a")); err != nil {
				t.Fatalf("round %d store: %v", round, err)
			}
			if err := store.StoreDeviceAuthorization(context.Background(), "device-other", "user-other", newDeviceCode("client-b")); err != nil {
				t.Fatalf("round %d store other: %v", round, err)
			}
			start := make(chan struct{})
			type outcome struct {
				record *models.DeviceCode
				err    error
			}
			results := make([]outcome, takeConcurrency)
			var wg sync.WaitGroup
			for i := 0; i < takeConcurrency; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					record, err := store.TakeByDeviceCode(context.Background(), "device-1")
					results[i] = outcome{record: record, err: err}
				}(i)
			}
			close(start)
			wg.Wait()
			winners := 0
			for i, r := range results {
				switch {
				case r.err == nil:
					if r.record == nil || r.record.ClientId != "client-a" {
						t.Fatalf("round %d taker %d: Take returned %v with nil error, want the stored record", round, i, r.record)
					}
					winners++
				case errors.Is(r.err, storage.ErrNotFound):
					if r.record != nil {
						t.Fatalf("round %d taker %d: Take returned a record alongside ErrNotFound", round, i)
					}
				default:
					t.Fatalf("round %d taker %d: Take error = %v, want nil or ErrNotFound", round, i, r.err)
				}
			}
			if winners != 1 {
				t.Fatalf("round %d: %d of %d concurrent takes obtained the record, want exactly 1", round, winners, takeConcurrency)
			}
			if _, err := store.FindByDeviceCode(context.Background(), "device-1"); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("round %d: FindByDeviceCode after take = %v, want ErrNotFound", round, err)
			}
			if _, err := store.FindByUserCode(context.Background(), "user-1"); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("round %d: FindByUserCode after take = %v, want ErrNotFound", round, err)
			}
			for name, find := range map[string]func() (*models.DeviceCode, error){
				"FindByDeviceCode": func() (*models.DeviceCode, error) {
					return store.FindByDeviceCode(context.Background(), "device-other")
				},
				"FindByUserCode": func() (*models.DeviceCode, error) {
					return store.FindByUserCode(context.Background(), "user-other")
				},
			} {
				other, err := find()
				if err != nil || other == nil || other.ClientId != "client-b" {
					t.Fatalf("round %d: %s of the untaken record = %v, %v; want the client-b record", round, name, other, err)
				}
			}
		}
		store := newStore()
		got, err := store.TakeByDeviceCode(context.Background(), "missing")
		if got != nil {
			t.Fatalf("TakeByDeviceCode(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.DeviceFlowStore) {
			_ = store.StoreDeviceAuthorization(context.Background(), "dev-1", "user-1", newDeviceCode("client-a"))
			_, _ = store.FindByDeviceCode(context.Background(), "dev-1")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.RemoveByDeviceCode(context.Background(), "dev-1")
		})
	})
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newDeviceCode("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveByDeviceCode(context.Background(), "missing"); err != nil {
			t.Fatalf("RemoveByDeviceCode(missing) = %v, want nil", err)
		}
		if err := store.RemoveByDeviceCode(context.Background(), "device-1"); err != nil {
			t.Fatalf("RemoveByDeviceCode: %v", err)
		}
		if err := store.RemoveByDeviceCode(context.Background(), "device-1"); err != nil {
			t.Fatalf("RemoveByDeviceCode(already removed) = %v, want nil", err)
		}
	})
	// The session of a device-flow record is usually written when the user
	// approves the flow, through UpdateByUserCode, not when the record is
	// first stored. A removal by session must select both kinds of record,
	// and must remove each one's device code and user code together.
	mustCase(t, "RemoveBySessionIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		atStore := newDeviceCode("client-a")
		atStore.SessionId = "session-1"
		if err := store.StoreDeviceAuthorization(context.Background(), "device-s1-stored", "user-s1-stored", atStore); err != nil {
			t.Fatalf("store device-s1-stored: %v", err)
		}
		if err := store.StoreDeviceAuthorization(context.Background(), "device-s1-approved", "user-s1-approved", newDeviceCode("client-a")); err != nil {
			t.Fatalf("store device-s1-approved: %v", err)
		}
		approved := newDeviceCode("client-a")
		approved.IsAuthorized = true
		approved.AuthorizedScopes = []string{"openid"}
		approved.SessionId = "session-1"
		pending, err := store.FindByUserCode(context.Background(), "user-s1-approved")
		if err != nil {
			t.Fatalf("find user-s1-approved: %v", err)
		}
		expectRecord(t, pending)
		if err := store.UpdateByUserCode(context.Background(), "user-s1-approved", approved, pending.Version); err != nil {
			t.Fatalf("approve user-s1-approved: %v", err)
		}
		other := newDeviceCode("client-a")
		other.SessionId = "session-2"
		if err := store.StoreDeviceAuthorization(context.Background(), "device-s2", "user-s2", other); err != nil {
			t.Fatalf("store device-s2: %v", err)
		}
		if err := store.StoreDeviceAuthorization(context.Background(), "device-none", "user-none", newDeviceCode("client-a")); err != nil {
			t.Fatalf("store device-none: %v", err)
		}

		count, err := store.RemoveDeviceCodesBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 2)
		for _, suffix := range []string{"s1-stored", "s1-approved"} {
			if _, err := store.FindByDeviceCode(context.Background(), "device-"+suffix); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("FindByDeviceCode(device-%s) after removal = %v, want ErrNotFound", suffix, err)
			}
			if _, err := store.FindByUserCode(context.Background(), "user-"+suffix); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("FindByUserCode(user-%s) after removal = %v, want ErrNotFound", suffix, err)
			}
		}
		for _, suffix := range []string{"s2", "none"} {
			if _, err := store.FindByDeviceCode(context.Background(), "device-"+suffix); err != nil {
				t.Fatalf("device code device-%s outside the session removed: %v", suffix, err)
			}
			if _, err := store.FindByUserCode(context.Background(), "user-"+suffix); err != nil {
				t.Fatalf("user code user-%s outside the session removed: %v", suffix, err)
			}
		}
		count, err = store.RemoveDeviceCodesBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 0)
	})
	// The subject of a device-flow record is DeviceCode.SubjectId(). It is
	// usually written when the user approves the flow, through
	// UpdateByUserCode; a store that notes the subject only when the record
	// is first stored misses the approved record.
	mustCase(t, "RemoveBySubjectIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectDeviceCodes(t, store)
		count, err := store.RemoveDeviceCodesBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 3)
		expectDeviceCodes(t, store, []string{"s1-a-approved", "s1-a-stored", "s1-b"}, []string{"s2-a", "pending-a"})
		count, err = store.RemoveDeviceCodesBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "RemoveBySubjectAndClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectDeviceCodes(t, store)
		count, err := store.RemoveDeviceCodesBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 2)
		expectDeviceCodes(t, store, []string{"s1-a-approved", "s1-a-stored"}, []string{"s1-b", "s2-a", "pending-a"})
		count, err = store.RemoveDeviceCodesBySubjectAndClient(context.Background(), "subject-1", "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.DeviceFlowStore, key, subjectId string) error {
				return store.StoreDeviceAuthorization(context.Background(), "device-"+key, "user-"+key, newSubjectDeviceCode(subjectId, "client-a"))
			},
			func(store storage.DeviceFlowStore, key, _ string) error {
				_, err := store.FindByDeviceCode(context.Background(), "device-"+key)
				return err
			},
			map[string]func(storage.DeviceFlowStore, string) error{
				"RemoveDeviceCodesBySubject": func(store storage.DeviceFlowStore, subjectId string) error {
					_, err := store.RemoveDeviceCodesBySubject(context.Background(), subjectId)
					return err
				},
				"RemoveDeviceCodesBySubjectAndClient": func(store storage.DeviceFlowStore, subjectId string) error {
					_, err := store.RemoveDeviceCodesBySubjectAndClient(context.Background(), subjectId, "client-a")
					return err
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.DeviceFlowStore, key, clientId string) error {
				return store.StoreDeviceAuthorization(context.Background(), "device-"+key, "user-"+key, newSubjectDeviceCode("subject-1", clientId))
			},
			func(store storage.DeviceFlowStore, key, _ string) error {
				_, err := store.FindByDeviceCode(context.Background(), "device-"+key)
				return err
			},
			map[string]func(storage.DeviceFlowStore, string) error{
				"RemoveDeviceCodesBySubjectAndClient": func(store storage.DeviceFlowStore, clientId string) error {
					_, err := store.RemoveDeviceCodesBySubjectAndClient(context.Background(), "subject-1", clientId)
					return err
				},
			})
	})
	mustCase(t, "ScopedRemoveEmptyArgumentMatchesNothing", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		blank := newDeviceCode("client-a")
		blank.SessionId = ""
		if err := store.StoreDeviceAuthorization(context.Background(), "device-blank", "user-blank", blank); err != nil {
			t.Fatalf("store: %v", err)
		}
		count, err := store.RemoveDeviceCodesBySession(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		if _, err := store.FindByDeviceCode(context.Background(), "device-blank"); err != nil {
			t.Fatalf("record without a session removed by an empty argument (device code): %v", err)
		}
		if _, err := store.FindByUserCode(context.Background(), "user-blank"); err != nil {
			t.Fatalf("record without a session removed by an empty argument (user code): %v", err)
		}
		for suffix, data := range map[string]*models.DeviceCode{
			"no-client": newSubjectDeviceCode("subject-1", ""),
			"no-fields": newDeviceCode(""),
		} {
			if err := store.StoreDeviceAuthorization(context.Background(), "device-"+suffix, "user-"+suffix, data); err != nil {
				t.Fatalf("store %s: %v", suffix, err)
			}
		}
		count, err = store.RemoveDeviceCodesBySubject(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		for _, pair := range emptySubjectClientPairs {
			count, err = store.RemoveDeviceCodesBySubjectAndClient(context.Background(), pair[0], pair[1])
			expectRemovedCount(t, count, err, 0)
		}
		expectDeviceCodes(t, store, nil, []string{"blank", "no-client", "no-fields"})
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.DeviceFlowStore) {
			data := newDeviceCode("client-a")
			data.SessionId = "session-1"
			_ = store.StoreDeviceAuthorization(context.Background(), "dev-1", "user-1", data)
			_, _ = store.RemoveDeviceCodesBySession(context.Background(), "session-1")
			_ = store.StoreDeviceAuthorization(context.Background(), "dev-2", "user-2", newSubjectDeviceCode("subject-1", "client-a"))
			_, _ = store.RemoveDeviceCodesBySubject(context.Background(), "subject-1")
			_ = store.StoreDeviceAuthorization(context.Background(), "dev-3", "user-3", newSubjectDeviceCode("subject-1", "client-a"))
			_, _ = store.RemoveDeviceCodesBySubjectAndClient(context.Background(), "subject-1", "client-a")
		})
	})
	// A credential that is being redeemed while the grants of its user are
	// revoked goes to one of the two: a redemption that obtained the record
	// after the removal counted it would issue tokens the revocation believes
	// prevented.
	cfg.mayCase(t, "TakeAndRemoveBySubjectExclusive", func(t *testing.T) {
		t.Parallel()
		expectOneTakeOrRemoval(t, newStore,
			func(store storage.DeviceFlowStore) error {
				return store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", newSubjectDeviceCode("subject-1", "client-a"))
			},
			func(store storage.DeviceFlowStore) error {
				_, err := store.TakeByDeviceCode(context.Background(), "device-1")
				return err
			},
			func(store storage.DeviceFlowStore) (int, error) {
				return store.RemoveDeviceCodesBySubject(context.Background(), "subject-1")
			},
			func(store storage.DeviceFlowStore) (int, error) {
				return store.RemoveDeviceCodesBySubjectAndClient(context.Background(), "subject-1", "client-a")
			})
	})
	runRoundTrips(t, cfg, newStore, deviceFlowRoundTrips)
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// storeSubjectDeviceCodes stores records of subject-1 for two clients, with
// the subject written by the approval or already present when the record is
// stored, an approved record of subject-2 for the same client, and a record
// nobody has approved. The codes of a record share the suffix used as key.
func storeSubjectDeviceCodes(t *testing.T, store storage.DeviceFlowStore) {
	t.Helper()
	put := func(suffix string, data *models.DeviceCode) {
		if err := store.StoreDeviceAuthorization(context.Background(), "device-"+suffix, "user-"+suffix, data); err != nil {
			t.Fatalf("store %s: %v", suffix, err)
		}
	}
	approve := func(suffix, subjectId, clientId string) {
		put(suffix, newDeviceCode(clientId))
		pending, err := store.FindByUserCode(context.Background(), "user-"+suffix)
		if err != nil {
			t.Fatalf("find %s: %v", suffix, err)
		}
		expectRecord(t, pending)
		approved := newSubjectDeviceCode(subjectId, clientId)
		approved.IsAuthorized = true
		approved.AuthorizedScopes = []string{"openid"}
		if err := store.UpdateByUserCode(context.Background(), "user-"+suffix, approved, pending.Version); err != nil {
			t.Fatalf("approve %s: %v", suffix, err)
		}
	}
	approve("s1-a-approved", "subject-1", "client-a")
	put("s1-a-stored", newSubjectDeviceCode("subject-1", "client-a"))
	approve("s1-b", "subject-1", "client-b")
	approve("s2-a", "subject-2", "client-a")
	put("pending-a", newDeviceCode("client-a"))
}

// expectDeviceCodes checks that both codes of the removed records miss and
// that an update does not create them again, and that both codes of the kept
// records are still found.
func expectDeviceCodes(t *testing.T, store storage.DeviceFlowStore, removed, kept []string) {
	t.Helper()
	for _, suffix := range removed {
		expectDeviceCodesMiss(t, store, suffix)
		if _, err := store.TakeByDeviceCode(context.Background(), "device-"+suffix); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("TakeByDeviceCode(device-%s) after the removal = %v, want ErrNotFound", suffix, err)
		}
		for _, version := range []int{1, 2} {
			if err := store.UpdateByUserCode(context.Background(), "user-"+suffix, newDeviceCode("client-a"), version); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("UpdateByUserCode(user-%s, version %d) after the removal = %v, want ErrNotFound", suffix, version, err)
			}
		}
		expectDeviceCodesMiss(t, store, suffix)
	}
	for _, suffix := range kept {
		if _, err := store.FindByDeviceCode(context.Background(), "device-"+suffix); err != nil {
			t.Fatalf("device code device-%s outside the scope removed: %v", suffix, err)
		}
		if _, err := store.FindByUserCode(context.Background(), "user-"+suffix); err != nil {
			t.Fatalf("user code user-%s outside the scope removed: %v", suffix, err)
		}
	}
}

func expectDeviceCodesMiss(t *testing.T, store storage.DeviceFlowStore, suffix string) {
	t.Helper()
	if _, err := store.FindByDeviceCode(context.Background(), "device-"+suffix); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("FindByDeviceCode(device-%s) after the removal = %v, want ErrNotFound", suffix, err)
	}
	if _, err := store.FindByUserCode(context.Background(), "user-"+suffix); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("FindByUserCode(user-%s) after the removal = %v, want ErrNotFound", suffix, err)
	}
}

func newSubjectDeviceCode(subjectId, clientId string) *models.DeviceCode {
	data := newDeviceCode(clientId)
	data.Subject = subjectPrincipal(subjectId)
	return data
}

func newDeviceCode(clientId string) *models.DeviceCode {
	return &models.DeviceCode{
		CreationTime:    fixedNow,
		Lifetime:        300,
		ClientId:        clientId,
		RequestedScopes: []string{"openid", "profile"},
	}
}

// expectDeviceRecord asserts that both lookups return a record carrying
// description and version.
func expectDeviceRecord(t *testing.T, store storage.DeviceFlowStore, deviceCode, userCode, description string, version int) {
	t.Helper()
	byUser, err := store.FindByUserCode(context.Background(), userCode)
	if err != nil {
		t.Fatalf("FindByUserCode(%s): %v", userCode, err)
	}
	byDevice, err := store.FindByDeviceCode(context.Background(), deviceCode)
	if err != nil {
		t.Fatalf("FindByDeviceCode(%s): %v", deviceCode, err)
	}
	for name, got := range map[string]*models.DeviceCode{"FindByUserCode": byUser, "FindByDeviceCode": byDevice} {
		if got == nil {
			t.Fatalf("%s: no record", name)
		}
		if got.Description != description {
			t.Fatalf("%s: Description = %q, want %q", name, got.Description, description)
		}
		if got.Version != version {
			t.Fatalf("%s: Version = %d, want %d", name, got.Version, version)
		}
	}
}
