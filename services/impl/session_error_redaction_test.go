// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	sessionpkg "github.com/gonewx/wicket/session"
)

// The errors UserSession returns for a session store failure name only the
// type of the store's error, which may repeat the session id, and unwrap to
// that error (DW-606).

// requireRedactedStoreError asserts that err reads want, does not carry the
// session id or the store's error text, and unwraps to the store's error.
func requireRedactedStoreError(t *testing.T, err error, want, sessionId string) {
	t.Helper()
	require.EqualError(t, err, want)
	require.NotContains(t, err.Error(), sessionId, "the error does not name the session")
	require.NotContains(t, err.Error(), "session store read-only", "the error does not carry the store's error text")
	require.ErrorIs(t, err, errSessionStoreReadOnly, "errors.Is finds the store's sentinel error")
	var naming *sessionNamingError
	require.ErrorAs(t, err, &naming, "errors.As finds the store's error of its own type")
	require.Equal(t, sessionId, naming.sessionId)
}

func TestUserSessionLoadSessionErrorDoesNotNameTheSession(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t, true)
	f.session.user = principalWithSubject("alice")
	f.store.err = &sessionNamingError{sessionId: "seed-session"}

	err := f.session.EnsureSessionIdCookie(context.Background())

	requireRedactedStoreError(t, err, "load session: *impl.sessionNamingError", "seed-session")
	require.Empty(t, f.session.session)
	require.False(t, f.sessionCookieCleared(), "a store failure leaves the session cookie for a later request")
}

// sessionNamingCreateStore fails to record new sessions with an error that
// names the session, and remembers the record it was given.
type sessionNamingCreateStore struct {
	sessionpkg.Store
	rec *sessionpkg.Record
}

func (s *sessionNamingCreateStore) CreateSession(_ context.Context, rec *sessionpkg.Record) error {
	s.rec = rec
	return &sessionNamingError{sessionId: rec.SessionID}
}

func TestUserSessionCreateSessionErrorDoesNotNameTheSession(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t, true)
	store := &sessionNamingCreateStore{Store: f.session.store}
	f.session.store = store

	created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("bob"), nil)

	require.NotNil(t, store.rec, "the store is asked to create the session")
	require.NotEmpty(t, store.rec.SessionID)
	requireRedactedStoreError(t, err, "create session: *impl.sessionNamingError", store.rec.SessionID)
	require.Empty(t, created)
	require.Empty(t, f.session.GetSessionId())
	require.Nil(t, f.session.GetUser())
	clients, err := f.session.GetClientList()
	require.NoError(t, err)
	require.Empty(t, clients, "no clients are left without a session")
	for _, c := range f.recorder.Result().Cookies() {
		if c.Name == "wicket.session" {
			require.False(t, c.MaxAge >= 0 && c.Value != "", "no session cookie is written: %v", c)
		}
	}
}

func TestUserSessionRenewSessionErrorDoesNotNameTheSession(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{})
	f.sessions.Store = sessionNamingRenewStore{Store: f.sessions.Store}

	created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)

	requireRedactedStoreError(t, err, "create session: renew session: *impl.sessionNamingError", formerSessionId)
	require.Empty(t, created)
	require.Empty(t, f.session.GetSessionId())
	require.Nil(t, f.session.GetUser())
	clients, err := f.session.GetClientList()
	require.NoError(t, err)
	require.Empty(t, clients, "no clients are left without a session")
	require.Nil(t, f.writtenSessionCookie(), "no session cookie is written")
}

// DeviceFlowInteractionService.Approve and SessionGrantRevoker.Revoke return
// errors that name only the operation or store and the type of the store's
// error, and unwrap to that error (DW-608, DW-609, DW-610).

func TestDeviceFlowApproveSessionStoreErrorDoesNotNameTheSession(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(store *recordingSessionStore, err error)
		want    string
	}{
		{
			name:    "read failure",
			arrange: func(store *recordingSessionStore, err error) { store.getErr = err },
			want:    "approve device authorization: get session: *impl.sessionNamingError",
		},
		{
			name:    "write failure",
			arrange: func(store *recordingSessionStore, err error) { store.addErr = err },
			want:    "approve device authorization: record client in session: *impl.sessionNamingError",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInteractionFixture()
			store := withSessions(t, f, nil)
			injected := &sessionNamingError{sessionId: "session-1"}
			tc.arrange(store, injected)

			err := f.service.Approve(context.Background(), "pending", subjectPrincipal("alice"), "session-1", []string{"openid"})

			requireRedactedStoreError(t, err, tc.want, "session-1")
			require.True(t, errors.Is(err, injected), "errors.Is finds the injected store error")
			require.Empty(t, f.codes.updates, "the device code is not written")
			require.False(t, f.codes.records["pending"].IsAuthorized, "the stored record is not modified")
		})
	}
}

func TestSessionGrantRevokerErrorDoesNotNameTheSession(t *testing.T) {
	t.Parallel()
	order := []string{"codes", "devices", "refresh", "reference", "persisted"}
	storeNames := map[string]string{
		"codes":     "authorization codes",
		"devices":   "device codes",
		"refresh":   "refresh tokens",
		"reference": "reference tokens",
		"persisted": "persisted grants",
	}
	cases := map[string][]string{"all stores": order}
	for _, store := range order {
		cases[storeNames[store]] = []string{store}
	}
	for name, failing := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := &sessionGrantStores{fail: map[string]error{}}
			var injected []error
			var lines []string
			for _, store := range failing {
				err := &sessionNamingError{sessionId: formerSessionId}
				stores.fail[store] = err
				injected = append(injected, err)
				lines = append(lines, storeNames[store]+": *impl.sessionNamingError")
			}
			logs := &bytes.Buffer{}

			err := stores.revoker(logs).Revoke(context.Background(), formerSessionId, "alice")

			require.EqualError(t, err, strings.Join(lines, "\n"))
			require.NotContains(t, err.Error(), formerSessionId, "the error does not name the session")
			require.NotContains(t, err.Error(), "session store read-only", "the error does not carry the store's error text")
			for _, cause := range injected {
				require.ErrorIs(t, err, cause, "errors.Is finds every store's error")
			}
			var naming *sessionNamingError
			require.ErrorAs(t, err, &naming)
			require.Equal(t, formerSessionId, naming.sessionId)
			require.Equal(t, allRemovals(formerSessionId), stores.calls, "every store is asked")
			require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
		})
	}
}
