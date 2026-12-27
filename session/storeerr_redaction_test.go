// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/test/storeerrecho"
)

type storeErrRedactionClock struct{ now time.Time }

func (c storeErrRedactionClock) Now() time.Time { return c.now }

// TestStoreErrRedactionCoordinatorValidateSession drives each session store
// call of Coordinator.ValidateSession into an echoing failure and checks that
// the returned error names the operation and the store error's type only,
// never the session id or the echo marker, while errors.Is still reaches the
// store error (DW-614).
func TestStoreErrRedactionCoordinatorValidateSession(t *testing.T) {
	t.Parallel()

	const sessionID = "storeerr-session-id-7f3a"
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	clock := storeErrRedactionClock{now: now}

	for _, tc := range []struct {
		method string
		want   string
	}{
		{method: "GetSession", want: "get session: *storeerrecho.Error"},
		{method: "TouchSession", want: "touch session: *storeerrecho.Error"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			t.Parallel()

			inner := session.NewMemoryStore(clock)
			if err := inner.CreateSession(context.Background(), &session.Record{
				SessionID: sessionID,
				SubjectID: "subject",
				Created:   now,
				Renewed:   now.Add(-time.Hour),
				Expires:   now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("create session: %v", err)
			}
			store := &storeerrecho.SessionStore{Inner: inner, Fail: storeerrecho.Only(tc.method)}

			valid, err := session.NewCoordinator(store, clock, true).ValidateSession(context.Background(), sessionID)
			if valid {
				t.Fatal("valid = true, want false")
			}
			if err == nil {
				t.Fatalf("%s did not surface an error", tc.method)
			}
			if failed := store.Failed(); len(failed) != 1 || failed[0] != tc.method {
				t.Fatalf("failed = %v, want [%s]", failed, tc.method)
			}
			if !errors.Is(err, storeerrecho.ErrEcho) {
				t.Fatalf("errors.Is(%v, ErrEcho) = false", err)
			}
			if leaks := storeerrecho.Leaks(err.Error(), sessionID); len(leaks) > 0 {
				t.Fatalf("error %q leaks %v", err, leaks)
			}
			if err.Error() != tc.want {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
		})
	}
}
