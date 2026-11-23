// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket/auth"
	sessionpkg "github.com/gonewx/wicket/session"
)

func countSessionCookies(rec *httptest.ResponseRecorder) int {
	n := 0
	for _, c := range rec.Result().Cookies() {
		if c.Name == "wicket.session" {
			n++
		}
	}
	return n
}

// TestUserSessionCreateSessionIdIsIdempotentForTheSameSubject verifies that a
// second sign-in of the same subject in the same request reuses the session:
// same id, a single stored record and no second session cookie.
func TestUserSessionCreateSessionIdIsIdempotentForTheSameSubject(t *testing.T) {
	t.Parallel()

	clock := newSessionStateClock()
	store := sessionpkg.NewMemoryStore(clock)
	rec := httptest.NewRecorder()
	acc := &recordingAccessor{req: httptest.NewRequest(http.MethodGet, "/", nil), rw: rec}
	us := newSessionUserSession(t, true, store, acc, clock)

	first, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}

	if first != second {
		t.Fatalf("second sign-in got session %q, want the first %q", second, first)
	}
	recs, err := store.GetSessionsBySubjectID(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].SessionID != first {
		t.Fatalf("stored sessions = %v, want exactly %q", recs, first)
	}
	if n := countSessionCookies(rec); n != 1 {
		t.Fatalf("session cookies written = %d, want 1", n)
	}
}

// TestUserSessionCreateSessionIdCreatesANewSessionForAnotherSubject verifies
// that another subject signing in on the same instance gets its own session.
func TestUserSessionCreateSessionIdCreatesANewSessionForAnotherSubject(t *testing.T) {
	t.Parallel()

	clock := newSessionStateClock()
	store := sessionpkg.NewMemoryStore(clock)
	acc := &recordingAccessor{req: httptest.NewRequest(http.MethodGet, "/", nil), rw: httptest.NewRecorder()}
	us := newSessionUserSession(t, true, store, acc, clock)

	alice, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := us.CreateSessionId(context.Background(), principalWithSubject("bob"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}

	if alice == bob {
		t.Fatalf("bob reused alice's session %q", alice)
	}
	if got, _ := store.GetSession(context.Background(), bob); got == nil || got.SubjectID != "bob" {
		t.Fatalf("bob's session record = %v, want subject bob", got)
	}
	if us.GetSessionId() != bob {
		t.Fatalf("current session = %q, want bob's %q", us.GetSessionId(), bob)
	}
}

// TestUserSessionCreateSessionIdAfterRemovalCreatesANewSession verifies that
// RemoveSessionIdCookie ends the reuse: the next sign-in of the same subject
// gets a new session.
func TestUserSessionCreateSessionIdAfterRemovalCreatesANewSession(t *testing.T) {
	t.Parallel()

	clock := newSessionStateClock()
	store := sessionpkg.NewMemoryStore(clock)
	acc := &recordingAccessor{req: httptest.NewRequest(http.MethodGet, "/", nil), rw: httptest.NewRecorder()}
	us := newSessionUserSession(t, true, store, acc, clock)

	first, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}
	if err := us.RemoveSessionIdCookie(); err != nil {
		t.Fatal(err)
	}
	second, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), &auth.Properties{})
	if err != nil {
		t.Fatal(err)
	}

	if first == second {
		t.Fatalf("sign-in after removal reused session %q", first)
	}
	recs, err := store.GetSessionsBySubjectID(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("stored sessions = %d, want 2", len(recs))
	}
}
