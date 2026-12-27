// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session

import (
	"context"
	"testing"
	"time"
)

// touchCountingStore counts the calls of TouchSession.
type touchCountingStore struct {
	*MemoryStore
	touched int
}

func (s *touchCountingStore) TouchSession(ctx context.Context, sessionID string, renewed time.Time) error {
	s.touched++
	return s.MemoryStore.TouchSession(ctx, sessionID, renewed)
}

// newTouchedSession returns a coordinator whose store holds the session s1,
// stamped at renewed and valid for an hour.
func newTouchedSession(t *testing.T, clock *testClock, renewed time.Time) (*Coordinator, *touchCountingStore) {
	t.Helper()
	store := &touchCountingStore{MemoryStore: NewMemoryStore(clock)}
	if err := store.CreateSession(context.Background(), &Record{
		SessionID: "s1",
		SubjectID: "u1",
		Created:   clock.Now(),
		Renewed:   renewed,
		Expires:   clock.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return NewCoordinator(store, clock, true), store
}

func TestCoordinatorTouchesAtMostOnceAMinute(t *testing.T) {
	t.Parallel()

	now := newTestClock().Now()
	for name, tc := range map[string]struct {
		renewed time.Time
		want    int
	}{
		"just now":             {renewed: now, want: 0},
		"59 seconds ago":       {renewed: now.Add(-59 * time.Second), want: 0},
		"30 seconds ahead":     {renewed: now.Add(30 * time.Second), want: 0},
		"60 seconds ago":       {renewed: now.Add(-time.Minute), want: 1},
		"two minutes ahead":    {renewed: now.Add(2 * time.Minute), want: 1},
		"never stamped before": {want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			coordinator, store := newTouchedSession(t, newTestClock(), tc.renewed)

			valid, err := coordinator.ValidateSession(context.Background(), "s1")

			if err != nil || !valid {
				t.Fatalf("ValidateSession = %t, %v, want a valid session", valid, err)
			}
			if store.touched != tc.want {
				t.Fatalf("touched %d times, want %d", store.touched, tc.want)
			}
			record, err := store.GetSession(context.Background(), "s1")
			if err != nil {
				t.Fatal(err)
			}
			want := tc.renewed
			if tc.want > 0 {
				want = now
			}
			if !record.Renewed.Equal(want) {
				t.Fatalf("Renewed = %v, want %v", record.Renewed, want)
			}
		})
	}
}

// This also held while every validation was written. The store is read each
// time, so a session that was just stamped ends as soon as its record says so.
func TestEndedSessionIsInvalidWithinTheTouchInterval(t *testing.T) {
	t.Parallel()

	for name, end := range map[string]func(*testing.T, *touchCountingStore, *testClock){
		"deleted": func(t *testing.T, store *touchCountingStore, _ *testClock) {
			if err := store.DeleteSession(context.Background(), "s1"); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(_ *testing.T, _ *touchCountingStore, clock *testClock) { clock.Advance(2 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newTestClock()
			coordinator, store := newTouchedSession(t, clock, clock.Now())
			clock.Advance(time.Hour - time.Second)
			if valid, err := coordinator.ValidateSession(context.Background(), "s1"); err != nil || !valid || store.touched != 1 {
				t.Fatalf("ValidateSession = %t, %v after %d stamps, want a valid session stamped now", valid, err, store.touched)
			}

			end(t, store, clock)

			if valid, err := coordinator.ValidateSession(context.Background(), "s1"); err != nil || valid {
				t.Fatalf("ValidateSession = %t, %v, want an invalid session", valid, err)
			}
		})
	}
}
