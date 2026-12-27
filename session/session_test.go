// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time          { return c.now }
func (c *testClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)}
}

func TestRecordExpiry(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	for name, tt := range map[string]struct {
		expires time.Time
		advance time.Duration
		want    bool
	}{
		"not expired": {
			expires: clock.Now().Add(time.Hour),
			advance: 0,
			want:    false,
		},
		"expired": {
			expires: clock.Now().Add(time.Hour),
			advance: 2 * time.Hour,
			want:    true,
		},
		"exact boundary": {
			expires: clock.Now().Add(time.Hour),
			advance: time.Hour + time.Nanosecond,
			want:    true,
		},
		"zero expires never expired": {
			expires: time.Time{},
			advance: 999 * time.Hour,
			want:    false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := &Record{Expires: tt.expires}
			checkTime := clock.Now().Add(tt.advance)
			if got := rec.IsExpired(checkTime); got != tt.want {
				t.Fatalf("IsExpired() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRecordAddClientID(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		initial  []string
		add      string
		wantNew  bool
		wantList []string
	}{
		"add to empty": {
			initial: nil, add: "c1", wantNew: true, wantList: []string{"c1"},
		},
		"add duplicate": {
			initial: []string{"c1"}, add: "c1", wantNew: false, wantList: []string{"c1"},
		},
		"add second": {
			initial: []string{"c1"}, add: "c2", wantNew: true, wantList: []string{"c1", "c2"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := &Record{ClientIDs: append([]string(nil), tt.initial...)}
			got := rec.AddClientID(tt.add)
			if got != tt.wantNew {
				t.Fatalf("AddClientID() = %v, want %v", got, tt.wantNew)
			}
			if len(rec.ClientIDs) != len(tt.wantList) {
				t.Fatalf("ClientIDs = %v, want %v", rec.ClientIDs, tt.wantList)
			}
		})
	}
}

func TestMemoryStoreLifecycle(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)

	rec := &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Created:   clock.Now(),
		Renewed:   clock.Now(),
		Expires:   clock.Now().Add(24 * time.Hour),
		ClientIDs: []string{"c1"},
	}

	if err := store.CreateSession(context.Background(), rec); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	got, err := store.GetSession(context.Background(), "s1")
	if err != nil || got == nil {
		t.Fatalf("GetSession: got=%v, err=%v", got, err)
	}
	if got.SubjectID != "u1" {
		t.Fatalf("SubjectID = %q, want u1", got.SubjectID)
	}
	if len(got.ClientIDs) != 1 || got.ClientIDs[0] != "c1" {
		t.Fatalf("ClientIDs = %v, want [c1]", got.ClientIDs)
	}

	got.ClientIDs = append(got.ClientIDs, "c2")
	got.Renewed = clock.Now().Add(time.Minute)
	if err := store.UpdateSession(context.Background(), got); err != nil {
		t.Fatalf("UpdateSession: %v", err)
	}

	got2, _ := store.GetSession(context.Background(), "s1")
	if len(got2.ClientIDs) != 2 {
		t.Fatalf("after update ClientIDs = %v, want 2 entries", got2.ClientIDs)
	}

	if err := store.DeleteSession(context.Background(), "s1"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	got3, _ := store.GetSession(context.Background(), "s1")
	if got3 != nil {
		t.Fatal("session should be nil after delete")
	}
}

func TestMemoryStoreCreateCollision(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)

	rec := &Record{SessionID: "s1", SubjectID: "u1", Expires: clock.Now().Add(time.Hour)}
	if err := store.CreateSession(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(context.Background(), rec); err == nil {
		t.Fatal("expected collision error")
	}
}

func TestMemoryStoreDeleteIdempotent(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(newTestClock())
	if err := store.DeleteSession(context.Background(), "nonexistent"); err != nil {
		t.Fatalf("delete nonexistent: %v", err)
	}
}

func TestMemoryStoreGetSessionNotFound(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(newTestClock())
	got, err := store.GetSession(context.Background(), "nope")
	if got != nil || !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected (nil, ErrSessionNotFound), got (%v, %v)", got, err)
	}
}

// TestMemoryStoreReturnsExpiredRecords pins that the memory store does not
// judge expiry on read: an expired record is returned and listed as stored, a
// read does not reclaim it, and a nil clock changes nothing because the store
// never reads its clock.
func TestMemoryStoreReturnsExpiredRecords(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		clock Clock
	}{
		"clock advanced past expiry": {clock: &testClock{now: newTestClock().Now().Add(2 * time.Hour)}},
		"nil clock":                  {clock: nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := NewMemoryStore(tt.clock)
			expires := newTestClock().Now().Add(time.Hour)
			if tt.clock == nil {
				expires = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			if err := store.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: expires, ClientIDs: []string{"c1"}}); err != nil {
				t.Fatal(err)
			}

			for round := range 2 {
				got, err := store.GetSession(context.Background(), "s1")
				if err != nil || got == nil {
					t.Fatalf("read %d: GetSession(expired) = (%v, %v), want the record", round+1, got, err)
				}
				if !got.Expires.Equal(expires) || len(got.ClientIDs) != 1 || got.ClientIDs[0] != "c1" {
					t.Fatalf("read %d: GetSession(expired) = %+v, want the stored record", round+1, got)
				}
				list, err := store.GetSessionsBySubjectID(context.Background(), "u1")
				if err != nil || len(list) != 1 || list[0].SessionID != "s1" {
					t.Fatalf("read %d: GetSessionsBySubjectID = (%v, %v), want the expired record listed", round+1, list, err)
				}
			}

			// The returned copies must not alias the stored record.
			got, _ := store.GetSession(context.Background(), "s1")
			got.ClientIDs[0] = "mutated"
			again, _ := store.GetSession(context.Background(), "s1")
			if again.ClientIDs[0] != "c1" {
				t.Fatalf("stored ClientIDs = %v, a caller mutation leaked into the store", again.ClientIDs)
			}
		})
	}
}

func TestMemoryStoreSubjectQueries(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)

	for i := range 3 {
		rec := &Record{
			SessionID: fmt.Sprintf("s%d", i),
			SubjectID: "u1",
			Expires:   clock.Now().Add(24 * time.Hour),
		}
		if err := store.CreateSession(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}

	sessions, err := store.GetSessionsBySubjectID(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 3 {
		t.Fatalf("GetBySubjectID: got %d, want 3", len(sessions))
	}

	count, err := store.DeleteSessionsBySubjectID(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("DeleteBySubjectID: got %d, want 3", count)
	}

	sessions2, _ := store.GetSessionsBySubjectID(context.Background(), "u1")
	if len(sessions2) != 0 {
		t.Fatalf("after delete, got %d sessions", len(sessions2))
	}
}

func TestMemoryStoreConcurrentAccess(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sid := fmt.Sprintf("s%d", id)
			rec := &Record{
				SessionID: sid,
				SubjectID: fmt.Sprintf("u%d", id%5),
				Expires:   clock.Now().Add(24 * time.Hour),
			}
			_ = store.CreateSession(context.Background(), rec)
			_, _ = store.GetSession(context.Background(), sid)
			rec.Renewed = clock.Now()
			_ = store.UpdateSession(context.Background(), rec)
			_ = store.DeleteSession(context.Background(), sid)
		}(i)
	}
	wg.Wait()
}

func TestCoordinatorDisabled(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		sessionID string
	}{
		"nil input":      {sessionID: ""},
		"any session id": {sessionID: "some-id"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			coord := NewCoordinator(nil, newTestClock(), false)
			valid, err := coord.ValidateSession(context.Background(), tt.sessionID)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !valid {
				t.Fatal("disabled coordinator should return true")
			}
		})
	}
}

func TestCoordinatorEnabledValidSession(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	coord := NewCoordinator(store, clock, true)

	rec := &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Created:   clock.Now(),
		Renewed:   clock.Now(),
		Expires:   clock.Now().Add(24 * time.Hour),
	}
	if err := store.CreateSession(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	valid, err := coord.ValidateSession(context.Background(), "s1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !valid {
		t.Fatal("valid session should return true")
	}
}

func TestCoordinatorEnabledExpiredSession(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	coord := NewCoordinator(store, clock, true)

	rec := &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Expires:   clock.Now().Add(time.Hour),
	}
	if err := store.CreateSession(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	clock.Advance(2 * time.Hour)

	valid, err := coord.ValidateSession(context.Background(), "s1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid {
		t.Fatal("expired session should return false")
	}

	got, err := store.GetSession(context.Background(), "s1")
	if err != nil || got == nil {
		t.Fatalf("expired session should stay in the store after validation: %v", err)
	}
}

func TestCoordinatorEnabledMissingSession(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	coord := NewCoordinator(store, clock, true)

	valid, err := coord.ValidateSession(context.Background(), "nonexistent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid {
		t.Fatal("missing session should return false")
	}
}

func TestCoordinatorEnabledStoreError(t *testing.T) {
	t.Parallel()

	coord := NewCoordinator(&failingStore{}, newTestClock(), true)

	valid, err := coord.ValidateSession(context.Background(), "s1")
	if err == nil {
		t.Fatal("expected store error")
	}
	if valid {
		t.Fatal("store error should return false (fail-closed)")
	}
}

type failingStore struct{}

func (failingStore) GetSession(context.Context, string) (*Record, error) {
	return nil, fmt.Errorf("store unavailable")
}
func (failingStore) CreateSession(context.Context, *Record) error {
	return fmt.Errorf("store unavailable")
}
func (failingStore) UpdateSession(context.Context, *Record) error {
	return fmt.Errorf("store unavailable")
}
func (failingStore) DeleteSession(context.Context, string) error {
	return fmt.Errorf("store unavailable")
}
func (failingStore) GetSessionsBySubjectID(context.Context, string) ([]*Record, error) {
	return nil, fmt.Errorf("store unavailable")
}
func (failingStore) DeleteSessionsBySubjectID(context.Context, string) (int, error) {
	return 0, fmt.Errorf("store unavailable")
}
func (failingStore) AddClientID(context.Context, string, string) error {
	return fmt.Errorf("store unavailable")
}
func (failingStore) RenewSession(context.Context, string, time.Time, time.Time) (*Record, error) {
	return nil, fmt.Errorf("store unavailable")
}
func (failingStore) TouchSession(context.Context, string, time.Time) error {
	return fmt.Errorf("store unavailable")
}
func (failingStore) DeleteExpired(context.Context, time.Time) (int, error) {
	return 0, fmt.Errorf("store unavailable")
}

func TestCoordinatorRenewedUpdate(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	coord := NewCoordinator(store, clock, true)

	rec := &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Created:   clock.Now(),
		Renewed:   clock.Now(),
		Expires:   clock.Now().Add(24 * time.Hour),
	}
	if err := store.CreateSession(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	clock.Advance(5 * time.Minute)

	valid, _ := coord.ValidateSession(context.Background(), "s1")
	if !valid {
		t.Fatal("session should be valid")
	}

	got, _ := store.GetSession(context.Background(), "s1")
	if got == nil {
		t.Fatal("session should exist")
	}
	if got.Renewed.Equal(rec.Created) {
		t.Fatal("Renewed should be updated after validation")
	}
}

// interleavingTouchStore runs a concurrent AddClientID and RenewSession on the
// underlying store after ValidateSession read the record and before its
// TouchSession lands, the order a race between the read and the write takes.
type interleavingTouchStore struct {
	*MemoryStore
	clientID string
	renewed  time.Time
	expires  time.Time
}

func (s *interleavingTouchStore) TouchSession(ctx context.Context, sessionID string, renewed time.Time) error {
	if err := s.MemoryStore.AddClientID(ctx, sessionID, s.clientID); err != nil {
		return err
	}
	if _, err := s.MemoryStore.RenewSession(ctx, sessionID, s.renewed, s.expires); err != nil {
		return err
	}
	return s.MemoryStore.TouchSession(ctx, sessionID, renewed)
}

// TestCoordinatorValidateKeepsConcurrentWrites pins DW-605: stamping Renewed
// keeps a client id appended and an Expires written on the same session after
// ValidateSession read the record.
func TestCoordinatorValidateKeepsConcurrentWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newTestClock()
	start := clock.Now()
	store := &interleavingTouchStore{
		MemoryStore: NewMemoryStore(clock),
		clientID:    "c2",
		renewed:     start.Add(time.Minute),
		expires:     start.Add(48 * time.Hour),
	}
	if err := store.CreateSession(ctx, &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Created:   start,
		Renewed:   start,
		Expires:   start.Add(24 * time.Hour),
		ClientIDs: []string{"c1"},
	}); err != nil {
		t.Fatal(err)
	}

	clock.Advance(5 * time.Minute)
	now := clock.Now()

	valid, err := NewCoordinator(store, clock, true).ValidateSession(ctx, "s1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !valid {
		t.Fatal("session should be valid")
	}

	got, err := store.GetSession(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.ClientIDs, []string{"c1", "c2"}) {
		t.Fatalf("ClientIDs = %v, want [c1 c2]", got.ClientIDs)
	}
	if !got.Expires.Equal(store.expires) {
		t.Fatalf("Expires = %v, want the renewal's %v", got.Expires, store.expires)
	}
	if !got.Renewed.Equal(now) {
		t.Fatalf("Renewed = %v, want the clock's now %v", got.Renewed, now)
	}
}

func TestMemoryStoreNilAndEmptyInput(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(newTestClock())

	if err := store.CreateSession(context.Background(), nil); err == nil {
		t.Fatal("nil session should error")
	}
	if err := store.CreateSession(context.Background(), &Record{}); err == nil {
		t.Fatal("empty session id should error")
	}
}

func TestMemoryStoreAddClientID(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	for name, tt := range map[string]struct {
		setup     func(*MemoryStore)
		sessionID string
		clientID  string
		wantList  []string
	}{
		"append to existing": {
			setup: func(s *MemoryStore) {
				_ = s.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: clock.Now().Add(time.Hour)})
			},
			sessionID: "s1", clientID: "c1", wantList: []string{"c1"},
		},
		"dedup existing client": {
			setup: func(s *MemoryStore) {
				_ = s.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: clock.Now().Add(time.Hour), ClientIDs: []string{"c1"}})
			},
			sessionID: "s1", clientID: "c1", wantList: []string{"c1"},
		},
		"missing session is no-op": {
			setup:     func(s *MemoryStore) {},
			sessionID: "ghost", clientID: "c1", wantList: nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := NewMemoryStore(clock)
			tt.setup(store)
			if err := store.AddClientID(context.Background(), tt.sessionID, tt.clientID); err != nil {
				t.Fatalf("AddClientID: %v", err)
			}
			got, _ := store.GetSession(context.Background(), tt.sessionID)
			if tt.wantList == nil {
				if got != nil {
					t.Fatalf("expected no session, got %+v", got)
				}
				return
			}
			if got == nil || len(got.ClientIDs) != len(tt.wantList) {
				t.Fatalf("ClientIDs = %v, want %v", got, tt.wantList)
			}
		})
	}
}

// TestMemoryStoreAddClientIDExpiredAppends pins that AddClientID does not
// judge expiry: a client id is appended (deduplicated) to an expired record,
// because expiry judgement belongs to the core caller.
func TestMemoryStoreAddClientIDExpiredAppends(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	if err := store.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)

	for _, clientID := range []string{"c1", "c1", "c2"} {
		if err := store.AddClientID(context.Background(), "s1", clientID); err != nil {
			t.Fatalf("AddClientID(%s) on expired: %v", clientID, err)
		}
	}
	got, err := store.GetSession(context.Background(), "s1")
	if err != nil {
		t.Fatalf("GetSession after adds: %v", err)
	}
	if len(got.ClientIDs) != 2 || got.ClientIDs[0] != "c1" || got.ClientIDs[1] != "c2" {
		t.Fatalf("ClientIDs = %v, want [c1 c2]", got.ClientIDs)
	}
}

func TestCoordinatorNilClockDoesNotPanic(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(nil)
	_ = store.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: time.Time{}})
	coord := NewCoordinator(store, nil, true)

	// A nil clock cannot decide expiry, so an enabled coordinator fails closed
	// (returns false, nil) rather than panicking — same direction as store==nil.
	valid, err := coord.ValidateSession(context.Background(), "s1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid {
		t.Fatal("enabled coordinator with nil clock should fail closed (false)")
	}
}

func TestMemoryStoreUpdateClearingSubjectReindexes(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	store := NewMemoryStore(clock)
	_ = store.CreateSession(context.Background(), &Record{SessionID: "s1", SubjectID: "u1", Expires: clock.Now().Add(time.Hour)})

	// Re-home the session under a new subject; the old subject must no longer
	// resolve it and the new subject must.
	updated := &Record{SessionID: "s1", SubjectID: "u2", Expires: clock.Now().Add(time.Hour)}
	if err := store.UpdateSession(context.Background(), updated); err != nil {
		t.Fatal(err)
	}

	if list, _ := store.GetSessionsBySubjectID(context.Background(), "u1"); len(list) != 0 {
		t.Fatalf("old subject should have 0 sessions, got %d", len(list))
	}
	if list, _ := store.GetSessionsBySubjectID(context.Background(), "u2"); len(list) != 1 {
		t.Fatalf("new subject should have 1 session, got %d", len(list))
	}
}

// nilRecordStore returns neither a record nor an error, which the port does
// not allow.
type nilRecordStore struct {
	Store
	touched bool
}

func (s *nilRecordStore) GetSession(context.Context, string) (*Record, error) { return nil, nil }

func (s *nilRecordStore) TouchSession(context.Context, string, time.Time) error {
	s.touched = true
	return nil
}

func TestCoordinatorTakesANilRecordForAMissingSession(t *testing.T) {
	t.Parallel()

	store := &nilRecordStore{}
	valid, err := NewCoordinator(store, newTestClock(), true).ValidateSession(context.Background(), "s1")
	if valid || err != nil {
		t.Fatalf("ValidateSession = %v, %v; want false, nil", valid, err)
	}
	if store.touched {
		t.Fatal("a session without a record was touched")
	}
}
