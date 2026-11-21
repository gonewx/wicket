// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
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
		byDevice, err := store.FindByDeviceCode(context.Background(), "device-1")
		if err != nil {
			t.Fatalf("FindByDeviceCode: %v", err)
		}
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
		authorized := newDeviceCode("client-a")
		authorized.IsAuthorized = true
		authorized.AuthorizedScopes = []string{"openid"}
		if err := store.UpdateByUserCode(context.Background(), "user-1", authorized); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := store.FindByUserCode(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("FindByUserCode after update: %v", err)
		}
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
		if err := store.UpdateByUserCode(context.Background(), "user-1", updated); err != nil {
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
		if err := store.UpdateByUserCode(context.Background(), "user-s1-approved", approved); err != nil {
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
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.DeviceFlowStore) {
			data := newDeviceCode("client-a")
			data.SessionId = "session-1"
			_ = store.StoreDeviceAuthorization(context.Background(), "dev-1", "user-1", data)
			_, _ = store.RemoveDeviceCodesBySession(context.Background(), "session-1")
		})
	})
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

func newDeviceCode(clientId string) *models.DeviceCode {
	return &models.DeviceCode{
		CreationTime:    fixedNow,
		Lifetime:        300,
		ClientId:        clientId,
		RequestedScopes: []string{"openid", "profile"},
	}
}
