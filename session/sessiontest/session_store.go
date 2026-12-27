// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package sessiontest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/recordcheck"
	"github.com/gonewx/wicket/session"
)

// RunSessionStoreSuite runs the conformance suite for a session.Store.
// newStore must return a fresh empty store on each call.
func RunSessionStoreSuite(t *testing.T, newStore func() session.Store, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.GetSession(cancelledContext(), "missing")
		expectSessionNotFound(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		err := store.CreateSession(cancelledContext(), rec)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.GetSession(context.Background(), "s1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetSession(context.Background(), "missing")
		if got != nil {
			t.Fatalf("GetSession(missing) = %v, want nil record with sentinel", got)
		}
		expectSessionNotFound(t, err)
	})
	mustCase(t, "SubjectQueryUnknownSubjectEmpty", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetSessionsBySubjectID(context.Background(), "nobody")
		if err != nil {
			t.Fatalf("GetSessionsBySubjectID(unknown) error = %v, want nil", err)
		}
		if len(got) != 0 {
			t.Fatalf("GetSessionsBySubjectID(unknown) = %v, want empty list", got)
		}
	})
	// Derived from: https://openid.net/specs/openid-connect-session-1_0.html
	// The session record tracks the relying parties it was established with;
	// appending a client id must be idempotent and never duplicate.
	mustCase(t, "AddClientIDAppendsDeduplicated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.CreateSession(context.Background(), newSessionRecord("s1", "u1")); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := store.AddClientID(context.Background(), "s1", "c1"); err != nil {
			t.Fatalf("add c1: %v", err)
		}
		if err := store.AddClientID(context.Background(), "s1", "c1"); err != nil {
			t.Fatalf("add c1 again: %v", err)
		}
		if err := store.AddClientID(context.Background(), "s1", "c2"); err != nil {
			t.Fatalf("add c2: %v", err)
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after adds: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if len(got.ClientIDs) != 2 || got.ClientIDs[0] != "c1" || got.ClientIDs[1] != "c2" {
			t.Fatalf("ClientIDs = %v, want [c1 c2]", got.ClientIDs)
		}
	})
	// Derived from: https://openid.net/specs/openid-connect-session-1_0.html
	// A session is bound to its establishing relying party list; the store
	// must not let an update of unrelated fields replace that list silently.
	mustCase(t, "UpdateSessionAppliesChanges", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		updated := *rec
		updated.DisplayName = "renamed"
		updated.ClientIDs = []string{"c1"}
		if err := store.UpdateSession(context.Background(), &updated); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after update: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if got.DisplayName != "renamed" {
			t.Fatalf("DisplayName = %q, want %q", got.DisplayName, "renamed")
		}
		if len(got.ClientIDs) != 1 || got.ClientIDs[0] != "c1" {
			t.Fatalf("ClientIDs = %v, want [c1]", got.ClientIDs)
		}
	})
	mustCase(t, "CreateSessionInsertOnly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newSessionRecord("s1", "u1")
		if err := store.CreateSession(context.Background(), first); err != nil {
			t.Fatalf("first create: %v", err)
		}
		second := newSessionRecord("s1", "u2")
		if err := store.CreateSession(context.Background(), second); err == nil {
			t.Fatal("second create with same id returned nil error")
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after collision: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if got.SubjectID != "u1" {
			t.Fatalf("stored SubjectID = %q, want original %q", got.SubjectID, "u1")
		}
		// The failed write must leave the subject index free of a duplicate
		// entry: the rejected subject resolves to no sessions.
		rejected, err := store.GetSessionsBySubjectID(context.Background(), "u2")
		if err != nil {
			t.Fatalf("subject query after collision: %v", err)
		}
		if len(rejected) != 0 {
			t.Fatalf("rejected subject resolves to %d sessions, want 0", len(rejected))
		}
	})
	mustCase(t, "UpdateSessionMissingIsNoOp", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.UpdateSession(context.Background(), newSessionRecord("ghost", "u1")); err != nil {
			t.Fatalf("update missing session error = %v, want nil no-op", err)
		}
		got, err := store.GetSession(context.Background(), "ghost")
		if got != nil || !errors.Is(err, session.ErrSessionNotFound) {
			t.Fatalf("update must not create the session: got=%v err=%v", got, err)
		}
	})
	mustCase(t, "DeleteSessionMissingIsNoOp", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.DeleteSession(context.Background(), "ghost"); err != nil {
			t.Fatalf("delete missing session error = %v, want nil no-op", err)
		}
	})
	mustCase(t, "AddClientIDMissingIsNoOp", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.AddClientID(context.Background(), "ghost", "c1"); err != nil {
			t.Fatalf("add client to missing session error = %v, want nil no-op", err)
		}
	})
	// Derived from: https://openid.net/specs/openid-connect-backchannel-1_0.html
	// Renewing a session moves only its times forward: the relying parties it
	// was established with must survive so logout still notifies them, and the
	// subject index must still list the session.
	mustCase(t, "RenewSessionUpdatesOnlyTimes", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.DisplayName = "Alice"
		rec.Created = fixedPast
		rec.Renewed = fixedPast
		rec.Expires = fixedPast
		rec.ClientIDs = []string{"c1"}
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		renewed := fixedNow
		expires := fixedNow.Add(24 * time.Hour)
		got, err := store.RenewSession(context.Background(), "s1", renewed, expires)
		if err != nil {
			t.Fatalf("renew expired session error = %v, want the renewed record", err)
		}
		recordcheck.RequireRecord(t, got)
		stored, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after renew: %v", err)
		}
		for label, r := range map[string]*session.Record{"returned": got, "stored": stored} {
			if r == nil {
				t.Fatalf("%s record is nil", label)
			}
			if r.SessionID != "s1" || r.SubjectID != "u1" || r.DisplayName != "Alice" || !r.Created.Equal(fixedPast) {
				t.Fatalf("%s record = %+v, want SessionID, SubjectID, DisplayName and Created unchanged", label, r)
			}
			if !r.Renewed.Equal(renewed) || !r.Expires.Equal(expires) {
				t.Fatalf("%s Renewed/Expires = %v/%v, want %v/%v", label, r.Renewed, r.Expires, renewed, expires)
			}
			if len(r.ClientIDs) != 1 || r.ClientIDs[0] != "c1" {
				t.Fatalf("%s ClientIDs = %v, want [c1]", label, r.ClientIDs)
			}
		}
		// The returned record is a copy: changing it must not reach the store.
		got.ClientIDs[0] = "mutated"
		again, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after mutating the returned record: %v", err)
		}
		recordcheck.RequireRecord(t, again)
		if len(again.ClientIDs) != 1 || again.ClientIDs[0] != "c1" {
			t.Fatalf("ClientIDs after mutating the returned record = %v, want [c1]", again.ClientIDs)
		}
		listed, err := store.GetSessionsBySubjectID(context.Background(), "u1")
		if err != nil {
			t.Fatalf("subject query after renew: %v", err)
		}
		if len(listed) != 1 || listed[0] == nil || listed[0].SessionID != "s1" {
			t.Fatalf("subject query after renew = %v, want [s1]", listed)
		}
	})
	// A renewal must not write back a stale client list: a client id appended
	// after the caller read the record survives the renewal and is returned.
	mustCase(t, "RenewSessionKeepsClientAddedAfterRead", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.ClientIDs = []string{"c1"}
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		read, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		recordcheck.RequireRecord(t, read)
		if err := store.AddClientID(context.Background(), "s1", "c2"); err != nil {
			t.Fatalf("add c2: %v", err)
		}
		expires := fixedNow.Add(24 * time.Hour)
		got, err := store.RenewSession(context.Background(), read.SessionID, fixedNow, expires)
		if err != nil {
			t.Fatalf("renew: %v", err)
		}
		stored, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after renew: %v", err)
		}
		for label, r := range map[string]*session.Record{"returned": got, "stored": stored} {
			if r == nil {
				t.Fatalf("%s record is nil", label)
			}
			if len(r.ClientIDs) != 2 || r.ClientIDs[0] != "c1" || r.ClientIDs[1] != "c2" {
				t.Fatalf("%s ClientIDs = %v, want [c1 c2] (client added after the read lost)", label, r.ClientIDs)
			}
			if !r.Renewed.Equal(fixedNow) || !r.Expires.Equal(expires) {
				t.Fatalf("%s Renewed/Expires = %v/%v, want %v/%v", label, r.Renewed, r.Expires, fixedNow, expires)
			}
		}
	})
	mustCase(t, "RenewSessionMissingReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.RenewSession(context.Background(), "ghost", fixedNow, fixedFuture)
		if got != nil {
			t.Fatalf("RenewSession(missing) = %v, want nil record with sentinel", got)
		}
		expectSessionNotFound(t, err)
		rec, err := store.GetSession(context.Background(), "ghost")
		if rec != nil || !errors.Is(err, session.ErrSessionNotFound) {
			t.Fatalf("renew must not create the session: got=%v err=%v", rec, err)
		}
	})
	// Stamping a session's last use moves only Renewed: the relying parties it
	// was established with and the expiry a renewal wrote must survive, and the
	// subject index must still list the session.
	mustCase(t, "TouchSessionUpdatesOnlyRenewed", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.DisplayName = "Alice"
		rec.Created = fixedPast
		rec.Renewed = fixedPast
		rec.Expires = fixedPast
		rec.ClientIDs = []string{"c1"}
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := store.TouchSession(context.Background(), "s1", fixedNow); err != nil {
			t.Fatalf("touch expired session error = %v, want nil", err)
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after touch: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if got.SessionID != "s1" || got.SubjectID != "u1" || got.DisplayName != "Alice" || !got.Created.Equal(fixedPast) {
			t.Fatalf("record = %+v, want SessionID, SubjectID, DisplayName and Created unchanged", got)
		}
		if !got.Renewed.Equal(fixedNow) {
			t.Fatalf("Renewed = %v, want %v", got.Renewed, fixedNow)
		}
		if !got.Expires.Equal(fixedPast) {
			t.Fatalf("Expires = %v, want %v unchanged", got.Expires, fixedPast)
		}
		if len(got.ClientIDs) != 1 || got.ClientIDs[0] != "c1" {
			t.Fatalf("ClientIDs = %v, want [c1]", got.ClientIDs)
		}
		listed, err := store.GetSessionsBySubjectID(context.Background(), "u1")
		if err != nil {
			t.Fatalf("subject query after touch: %v", err)
		}
		if len(listed) != 1 || listed[0] == nil || listed[0].SessionID != "s1" {
			t.Fatalf("subject query after touch = %v, want [s1]", listed)
		}
	})
	// A touch must not write back a stale record: a client id appended and an
	// expiry renewed after the caller read the record survive the touch.
	mustCase(t, "TouchSessionKeepsWritesAfterRead", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.ClientIDs = []string{"c1"}
		rec.Expires = fixedFuture
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		read, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		recordcheck.RequireRecord(t, read)
		if err := store.AddClientID(context.Background(), "s1", "c2"); err != nil {
			t.Fatalf("add c2: %v", err)
		}
		renewedExpires := fixedFuture.Add(24 * time.Hour)
		if _, err := store.RenewSession(context.Background(), "s1", fixedNow, renewedExpires); err != nil {
			t.Fatalf("renew: %v", err)
		}
		touched := fixedNow.Add(time.Minute)
		if err := store.TouchSession(context.Background(), read.SessionID, touched); err != nil {
			t.Fatalf("touch: %v", err)
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get after touch: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if len(got.ClientIDs) != 2 || got.ClientIDs[0] != "c1" || got.ClientIDs[1] != "c2" {
			t.Fatalf("ClientIDs = %v, want [c1 c2] (client added after the read lost)", got.ClientIDs)
		}
		if !got.Expires.Equal(renewedExpires) {
			t.Fatalf("Expires = %v, want the renewal's %v (rolled back by the touch)", got.Expires, renewedExpires)
		}
		if !got.Renewed.Equal(touched) {
			t.Fatalf("Renewed = %v, want %v", got.Renewed, touched)
		}
	})
	mustCase(t, "TouchSessionMissingReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expectSessionNotFound(t, store.TouchSession(context.Background(), "ghost", fixedNow))
		rec, err := store.GetSession(context.Background(), "ghost")
		if rec != nil || !errors.Is(err, session.ErrSessionNotFound) {
			t.Fatalf("touch must not create the session: got=%v err=%v", rec, err)
		}
	})
	mustCase(t, "ReclaimBoundaryStrictlyBefore", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newSessionRecord("expired", "u1")
		expired.Expires = fixedPast
		boundary := newSessionRecord("boundary", "u1")
		boundary.Expires = fixedNow
		alive := newSessionRecord("alive", "u1")
		alive.Expires = fixedFuture
		noExpiry := newSessionRecord("no-expiry", "u1")
		for _, rec := range []*session.Record{expired, boundary, alive, noExpiry} {
			if err := store.CreateSession(context.Background(), rec); err != nil {
				t.Fatalf("create %s: %v", rec.SessionID, err)
			}
		}
		count, err := store.DeleteExpired(context.Background(), fixedNow)
		if err != nil {
			t.Fatalf("DeleteExpired: %v", err)
		}
		if count != 1 {
			t.Fatalf("DeleteExpired count = %d, want 1 (only the strictly-before record)", count)
		}
		if _, err := store.GetSession(context.Background(), "expired"); !errors.Is(err, session.ErrSessionNotFound) {
			t.Fatalf("expired session still present: %v", err)
		}
		for _, id := range []string{"boundary", "alive", "no-expiry"} {
			if _, err := store.GetSession(context.Background(), id); err != nil {
				t.Fatalf("session %s removed: %v", id, err)
			}
		}
	})
	// Derived from: https://openid.net/specs/openid-connect-backchannel-1_0.html
	// A back-channel logout event terminates the subject's sessions; the
	// storage face of that event removes every session of the subject.
	mustCase(t, "SubjectLogoutRemovesAllSessions", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for i := range 3 {
			if err := store.CreateSession(context.Background(), newSessionRecord("s"+string(rune('1'+i)), "u1")); err != nil {
				t.Fatalf("create: %v", err)
			}
		}
		if err := store.CreateSession(context.Background(), newSessionRecord("other", "u2")); err != nil {
			t.Fatalf("create other: %v", err)
		}
		count, err := store.DeleteSessionsBySubjectID(context.Background(), "u1")
		if err != nil {
			t.Fatalf("delete by subject: %v", err)
		}
		if count != 3 {
			t.Fatalf("deleted count = %d, want 3", count)
		}
		left, err := store.GetSessionsBySubjectID(context.Background(), "u1")
		if err != nil {
			t.Fatalf("subject query after logout: %v", err)
		}
		if len(left) != 0 {
			t.Fatalf("subject u1 still resolves to %d sessions, want 0", len(left))
		}
		if _, err := store.GetSession(context.Background(), "other"); err != nil {
			t.Fatalf("unrelated subject session removed: %v", err)
		}
	})
	// Derived from: https://openid.net/specs/openid-connect-backchannel-1_0.html
	// A logout terminates the session; the storage face must make the record
	// unreadable afterwards, exactly like a revocation.
	mustCase(t, "SessionLogoutRemovesRecord", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.CreateSession(context.Background(), newSessionRecord("s1", "u1")); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := store.DeleteSession(context.Background(), "s1"); err != nil {
			t.Fatalf("delete: %v", err)
		}
		got, err := store.GetSession(context.Background(), "s1")
		if got != nil {
			t.Fatalf("logged-out session = %v, want nil", got)
		}
		expectSessionNotFound(t, err)
	})
	// Expiry judgement lives in the core, not in the store: a read returns an
	// expired record as stored and does not reclaim it, so the core can still
	// act on it (for example revoke what the session issued). Reclamation is
	// DeleteExpired's job alone.
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.Expires = fixedPast
		rec.ClientIDs = []string{"c1"}
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		for round := range 2 {
			got, err := store.GetSession(context.Background(), "s1")
			if err != nil {
				t.Fatalf("read %d of expired session error = %v, want the record", round+1, err)
			}
			recordcheck.RequireRecord(t, got)
			if got.SessionID != "s1" || got.SubjectID != "u1" || !got.Expires.Equal(fixedPast) {
				t.Fatalf("read %d of expired session = %+v, want the stored record", round+1, got)
			}
			if len(got.ClientIDs) != 1 || got.ClientIDs[0] != "c1" {
				t.Fatalf("read %d ClientIDs = %v, want [c1]", round+1, got.ClientIDs)
			}
		}
	})
	mustCase(t, "ExpiredRecordStillListedBySubject", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newSessionRecord("expired", "u1")
		expired.Expires = fixedPast
		alive := newSessionRecord("alive", "u1")
		for _, rec := range []*session.Record{expired, alive} {
			if err := store.CreateSession(context.Background(), rec); err != nil {
				t.Fatalf("create %s: %v", rec.SessionID, err)
			}
		}
		for round := range 2 {
			listed, err := store.GetSessionsBySubjectID(context.Background(), "u1")
			if err != nil {
				t.Fatalf("subject query %d: %v", round+1, err)
			}
			seen := make(map[string]bool, len(listed))
			for _, rec := range listed {
				recordcheck.RequireRecord(t, rec)
				seen[rec.SessionID] = true
			}
			if len(listed) != 2 || !seen["expired"] || !seen["alive"] {
				t.Fatalf("subject query %d listed %v, want both the expired and the live session", round+1, listed)
			}
		}
		if _, err := store.GetSession(context.Background(), "expired"); err != nil {
			t.Fatalf("expired session reclaimed by the subject query: %v", err)
		}
	})
	// Expiry judgement lives in the core-side coordinator, not in the store:
	// an expired record is reported invalid and stays readable (the
	// coordinator judges, it does not reclaim; DeleteExpired is the sole
	// reclamation entry), a live record is reported valid with its renewal
	// stamped from the injected clock.
	mustCase(t, "ExpiryJudgementLivesInCoordinator", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		coord := session.NewCoordinator(store, suiteClockAt, true)
		// The coordinator takes nil for a session that does not exist, so a
		// store that returns it for one it holds is reported here.
		expectStored := func(sessionID string) {
			t.Helper()
			got, err := store.GetSession(context.Background(), sessionID)
			if err != nil {
				t.Fatalf("get %s: %v", sessionID, err)
			}
			recordcheck.RequireRecord(t, got)
		}

		expired := newSessionRecord("expired", "u1")
		expired.Expires = fixedPast
		if err := store.CreateSession(context.Background(), expired); err != nil {
			t.Fatalf("create expired: %v", err)
		}
		expectStored("expired")
		valid, err := coord.ValidateSession(context.Background(), "expired")
		if err != nil {
			t.Fatalf("validate expired: %v", err)
		}
		if valid {
			t.Fatal("expired session reported valid")
		}
		if _, err := store.GetSession(context.Background(), "expired"); err != nil {
			t.Fatalf("expired session not readable after validation: %v", err)
		}

		alive := newSessionRecord("alive", "u2")
		alive.Expires = fixedFuture
		if err := store.CreateSession(context.Background(), alive); err != nil {
			t.Fatalf("create alive: %v", err)
		}
		expectStored("alive")
		valid, err = coord.ValidateSession(context.Background(), "alive")
		if err != nil {
			t.Fatalf("validate alive: %v", err)
		}
		if !valid {
			t.Fatal("live session reported invalid")
		}
		got, err := store.GetSession(context.Background(), "alive")
		if err != nil {
			t.Fatalf("get after renewal: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if !got.Renewed.Equal(fixedNow) {
			t.Fatalf("Renewed = %v, want injected clock value %v", got.Renewed, fixedNow)
		}
	})
	mustCase(t, "RecordRoundTrips", func(t *testing.T) {
		t.Parallel()
		checkRecordRoundTrips(t, newStore())
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		assertNoBackgroundGoroutines(t, newStore, func(store session.Store) {
			_ = store.CreateSession(context.Background(), newSessionRecord("s1", "u1"))
			_, _ = store.GetSession(context.Background(), "s1")
			_, _ = store.RenewSession(context.Background(), "s1", fixedNow, fixedFuture)
			_ = store.TouchSession(context.Background(), "s1", fixedNow)
			_, _ = store.DeleteExpired(context.Background(), fixedNow)
			_ = store.DeleteSession(context.Background(), "s1")
		})
	})
	cfg.mayCase(t, "ConcurrentAddClientIDAllCollected", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.CreateSession(context.Background(), newSessionRecord("s1", "u1")); err != nil {
			t.Fatalf("create: %v", err)
		}
		const workers = 8
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				_ = store.AddClientID(context.Background(), "s1", "c"+string(rune('a'+n)))
			}(i)
		}
		wg.Wait()
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if len(got.ClientIDs) != workers {
			t.Fatalf("collected %d client ids, want %d (no loss under concurrency)", len(got.ClientIDs), workers)
		}
	})
	cfg.mayCase(t, "ConcurrentRenewAndAddClientIDNoLoss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.CreateSession(context.Background(), newSessionRecord("s1", "u1")); err != nil {
			t.Fatalf("create: %v", err)
		}
		const workers = 8
		var wg sync.WaitGroup
		renewErrs := make(chan error, workers)
		for i := range workers {
			wg.Add(2)
			go func(n int) {
				defer wg.Done()
				_ = store.AddClientID(context.Background(), "s1", "c"+string(rune('a'+n)))
			}(i)
			go func(n int) {
				defer wg.Done()
				at := fixedNow.Add(time.Duration(n) * time.Minute)
				_, err := store.RenewSession(context.Background(), "s1", at, at.Add(24*time.Hour))
				renewErrs <- err
			}(i)
		}
		wg.Wait()
		close(renewErrs)
		for err := range renewErrs {
			if err != nil {
				t.Fatalf("concurrent renew: %v", err)
			}
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if len(got.ClientIDs) != workers {
			t.Fatalf("collected %d client ids, want %d (renewal overwrote concurrent adds)", len(got.ClientIDs), workers)
		}
		if !got.Expires.Equal(got.Renewed.Add(24 * time.Hour)) {
			t.Fatalf("Renewed/Expires = %v/%v, want a pair written by one renewal", got.Renewed, got.Expires)
		}
	})
	cfg.mayCase(t, "ConcurrentTouchRenewAndAddClientIDNoLoss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		rec := newSessionRecord("s1", "u1")
		rec.Expires = fixedFuture
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatalf("create: %v", err)
		}
		const workers = 8
		var wg sync.WaitGroup
		errs := make(chan error, 2*workers)
		for i := range workers {
			wg.Add(3)
			go func(n int) {
				defer wg.Done()
				_ = store.AddClientID(context.Background(), "s1", "c"+string(rune('a'+n)))
			}(i)
			go func(n int) {
				defer wg.Done()
				_, err := store.RenewSession(context.Background(), "s1", fixedNow, fixedFuture.Add(time.Duration(n+1)*time.Hour))
				errs <- err
			}(i)
			go func(n int) {
				defer wg.Done()
				errs <- store.TouchSession(context.Background(), "s1", fixedNow.Add(time.Duration(n)*time.Second))
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent renew or touch: %v", err)
			}
		}
		got, err := store.GetSession(context.Background(), "s1")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		recordcheck.RequireRecord(t, got)
		if len(got.ClientIDs) != workers {
			t.Fatalf("collected %d client ids, want %d (touch overwrote concurrent adds)", len(got.ClientIDs), workers)
		}
		renewed := false
		for i := range workers {
			if got.Expires.Equal(fixedFuture.Add(time.Duration(i+1) * time.Hour)) {
				renewed = true
			}
		}
		if !renewed {
			t.Fatalf("Expires = %v, want one written by a renewal (touch rolled it back)", got.Expires)
		}
	})
	cfg.mayCase(t, "ConcurrentCreateSessionSingleWinner", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		const workers = 8
		var wg sync.WaitGroup
		successes := make(chan bool, workers)
		for i := range workers {
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				err := store.CreateSession(context.Background(), newSessionRecord("s1", "u"+string(rune('a'+n))))
				successes <- err == nil
			}(i)
		}
		wg.Wait()
		close(successes)
		winners := 0
		for ok := range successes {
			if ok {
				winners++
			}
		}
		if winners != 1 {
			t.Fatalf("%d concurrent creates succeeded, want exactly 1", winners)
		}
	})
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// fullSessionRecord sets every field, and changedSessionRecord is what an
// update writes: other values for all but the ids and the creation.
func fullSessionRecord() *session.Record {
	return &session.Record{
		SessionID:   "s1",
		SubjectID:   "u1",
		DisplayName: "Alice",
		Created:     fixedPast,
		Renewed:     fixedNow,
		Expires:     fixedFuture,
		ClientIDs:   []string{"c1", "c2"},
	}
}

func changedSessionRecord() *session.Record {
	rec := fullSessionRecord()
	rec.DisplayName = "Alice Smith"
	rec.Renewed = fixedNow.Add(time.Hour)
	rec.Expires = fixedFuture.Add(time.Hour)
	rec.ClientIDs = []string{"c2", "c3"}
	return rec
}

// checkRecordRoundTrips checks every field after the creation and after an
// update, as read by the session id and as listed by the subject. A session
// that loses its expiry never expires, and one that loses its subject is
// missed when the sessions of the user are listed or removed. The order of the
// client ids has no meaning here.
func checkRecordRoundTrips(t testing.TB, store session.Store) {
	expect := func(when string, want *session.Record) {
		t.Helper()
		got, err := store.GetSession(context.Background(), want.SessionID)
		if err != nil {
			t.Fatalf("GetSession %s: %v", when, err)
		}
		for _, difference := range recordcheck.Differences(want, got) {
			t.Errorf("GetSession %s: %s", when, difference)
		}
		listed, err := store.GetSessionsBySubjectID(context.Background(), want.SubjectID)
		if err != nil {
			t.Fatalf("GetSessionsBySubjectID %s: %v", when, err)
		}
		if len(listed) != 1 {
			t.Fatalf("GetSessionsBySubjectID %s returned %d sessions, want 1", when, len(listed))
		}
		recordcheck.RequireRecord(t, listed[0])
		for _, difference := range recordcheck.Differences(want, listed[0]) {
			t.Errorf("GetSessionsBySubjectID %s: %s", when, difference)
		}
	}
	if err := store.CreateSession(context.Background(), fullSessionRecord()); err != nil {
		t.Fatalf("create: %v", err)
	}
	expect("after the creation", fullSessionRecord())
	if err := store.UpdateSession(context.Background(), changedSessionRecord()); err != nil {
		t.Fatalf("update: %v", err)
	}
	expect("after the update", changedSessionRecord())
}

func newSessionRecord(sessionID, subjectID string) *session.Record {
	return &session.Record{
		SessionID: sessionID,
		SubjectID: subjectID,
		Created:   fixedNow,
		Renewed:   fixedNow,
		Expires:   fixedFuture,
	}
}
