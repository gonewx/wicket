// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
	sessionpkg "github.com/gonewx/wicket/session"
)

// While the grants of a browser session are revoked when another subject
// signs in on it, the session cookie outlives the session record by the
// expired session retention, and a restored session whose record expired
// keeps the cookie for its own subject and is revoked for another one. With
// the revocation off nothing changes, see session_restore_test.go.

// sessionLifetime is the session lifetime newSessionUserSession configures.
const sessionLifetime = 24 * time.Hour

// expireFormerSession moves the fixture's clock past the expiry of the
// seeded session record.
func (f *revocationFixture) expireFormerSession(t *testing.T) {
	t.Helper()
	f.clock.now = f.clock.now.Add(2 * time.Hour)
	record, err := f.memory.GetSession(context.Background(), formerSessionId)
	require.NoError(t, err)
	require.True(t, record.IsExpired(f.clock.now), "the former session has expired")
}

// sessionCookieWritten reports whether the response sets the session cookie
// at all.
func (f *revocationFixture) sessionCookieWritten() bool {
	return f.writtenSessionCookie() != nil
}

// requireExpiredSessionWarning asserts that the logs hold exactly one lost
// session warning, for an expired session, that does not name the session.
func (f *revocationFixture) requireExpiredSessionWarning(t *testing.T) {
	t.Helper()
	logs := f.logs.String()
	var warnings []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "level=WARN") {
			warnings = append(warnings, line)
		}
	}
	require.Len(t, warnings, 1, logs)
	require.Contains(t, warnings[0], "will not notify relying parties")
	require.Contains(t, warnings[0], "reason=expired")
	require.NotContains(t, logs, formerSessionId)
}

// requireFormerSessionKept asserts that the expired record is still stored
// as it was.
func (f *revocationFixture) requireFormerSessionKept(t *testing.T) {
	t.Helper()
	record, err := f.memory.GetSession(context.Background(), formerSessionId)
	require.NoError(t, err, "the expired session record is kept")
	require.Equal(t, "alice", record.SubjectID)
}

func TestUserSessionCookieOutlivesTheSessionWhileTheRevocationIsOn(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		retention time.Duration
		noRevoker bool
		maxAge    time.Duration
	}{
		"retention not set":               {maxAge: 2 * sessionLifetime},
		"retention set":                   {retention: 3 * time.Hour, maxAge: sessionLifetime + 3*time.Hour},
		"negative retention":              {retention: -time.Hour, maxAge: 2 * sessionLifetime},
		"revocation off, retention unset": {noRevoker: true, maxAge: sessionLifetime},
		"revocation off, retention set":   {noRevoker: true, retention: 3 * time.Hour, maxAge: sessionLifetime},
	}
	for name, tc := range cases {
		for _, continued := range []bool{false, true} {
			sub := "a new session"
			if continued {
				sub = "a continued session"
			}
			t.Run(name+", "+sub, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: tc.noRevoker})
				f.session.retention = tc.retention
				subject := "bob"
				if continued {
					if tc.noRevoker {
						t.Skip("a session is continued only while the revocation is on")
					}
					subject = "alice"
				}

				f.signInOn(t, subject, continued)

				cookie := f.writtenSessionCookie()
				require.Equal(t, int(tc.maxAge.Seconds()), cookie.MaxAge)
				record, err := f.memory.GetSession(context.Background(), f.session.GetSessionId())
				require.NoError(t, err)
				require.Equal(t, f.clock.now.Add(sessionLifetime), record.Expires, "the record still expires after one session lifetime")
			})
		}
	}
}

// The retention configured in ServerSideSessionOptions reaches the session
// cookie of a UserSession built by NewUserSession.
func TestUserSessionCookieMaxAgeReadsTheConfiguredRetention(t *testing.T) {
	t.Parallel()
	clock := newSessionStateClock()
	opts := &config_options.WicketOptions{
		ServerSideSessions: &config_options.ServerSideSessionOptions{
			Enabled:                 true,
			SessionLifetime:         2 * time.Hour,
			ExpiredSessionRetention: 3 * time.Hour,
			CookieName:              "wicket.session",
			CookieSecure:            true,
			CookieSameSite:          http.SameSiteNoneMode,
		},
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	us := NewUserSession(&recordingAccessor{req: request, rw: recorder}, nil, opts, clock, nil, nil, nil, sessionpkg.NewMemoryStore(clock))
	stores := &sessionGrantStores{fail: map[string]error{}}
	us.SetSessionGrantRevoker(stores.revoker(&bytes.Buffer{}), newTaggingProtector())

	_, err := us.CreateSessionId(context.Background(), principalWithSubject("bob"), nil)
	require.NoError(t, err)

	var cookie *http.Cookie
	for _, c := range recorder.Result().Cookies() {
		if c.Name == "wicket.session" {
			cookie = c
		}
	}
	require.NotNil(t, cookie, "the session cookie is written")
	require.Equal(t, 5*60*60, cookie.MaxAge, "the cookie lives for the 2h lifetime and the 3h retention")
}

func TestUserSessionRestoreKeepsTheCookieOfTheOwnExpiredSession(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{})
	f.expireFormerSession(t)
	f.session.user = principalWithSubject("alice")

	require.Empty(t, f.session.GetSessionId())
	clients, err := f.session.GetClientList()
	require.NoError(t, err)
	require.Empty(t, clients, "the expired session's clients are not taken over")
	require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))

	require.Empty(t, f.stores.calls, "the own expired session is not revoked")
	require.False(t, f.sessionCookieWritten(), "the session cookie is kept")
	f.requireExpiredSessionWarning(t)
	f.requireFormerSessionKept(t)
	record, err := f.memory.GetSession(context.Background(), formerSessionId)
	require.NoError(t, err)
	require.Equal(t, []string{"client-a"}, record.ClientIDs, "no client is recorded for the expired session")

	// The kept cookie lets the subject continue the session when signing in.
	f.signInOn(t, "alice", true)
}

func TestUserSessionRestoreRevokesAnotherSubjectsExpiredSession(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{})
	f.expireFormerSession(t)
	f.session.user = principalWithSubject("bob")
	f.stores.onCall = func() {
		require.False(t, f.sessionCookieCleared(), "grants are revoked before the session cookie is cleared")
	}

	require.Empty(t, f.session.GetSessionId())

	require.Equal(t, allRemovals(formerSessionId), f.stores.calls)
	require.True(t, f.sessionCookieCleared())
	f.requireExpiredSessionWarning(t)
	f.requireFormerSessionKept(t)
}

func TestUserSessionRestoreKeepsTheCookieOfAnUnauthenticatedRequestOnAnExpiredSession(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{})
	f.expireFormerSession(t)

	require.Empty(t, f.session.GetSessionId())

	require.Zero(t, f.sessions.reads, "the store is not read without an authenticated subject")
	require.Empty(t, f.stores.calls)
	require.False(t, f.sessionCookieWritten())
}

func TestUserSessionEnsureOnAnExpiredSessionWhileTheRevocationIsOn(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		subject string
		revoked bool
		cleared bool
		warned  bool
	}{
		"the session's own subject": {subject: "alice", warned: true},
		"another subject":           {subject: "bob", revoked: true, cleared: true, warned: true},
		"no authenticated user":     {cleared: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSession(t)
			if tc.subject != "" {
				f.session.user = principalWithSubject(tc.subject)
			}
			f.stores.onCall = func() {
				require.False(t, f.sessionCookieCleared(), "grants are revoked before the session cookie is cleared")
			}

			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))

			require.Empty(t, f.session.session, "the expired session is not adopted")
			require.Empty(t, f.session.clients)
			if tc.revoked {
				require.Equal(t, allRemovals(formerSessionId), f.stores.calls)
			} else {
				require.Empty(t, f.stores.calls)
			}
			require.Equal(t, tc.cleared, f.sessionCookieCleared())
			if !tc.cleared {
				require.False(t, f.sessionCookieWritten(), "the session cookie is kept")
			}
			if tc.warned {
				f.requireExpiredSessionWarning(t)
				require.Empty(t, f.session.GetSessionId(), "a later restore in the request adopts nothing")
				f.requireExpiredSessionWarning(t)
			} else {
				require.NotContains(t, f.logs.String(), "level=WARN")
			}
			f.requireFormerSessionKept(t)
		})
	}
}

func TestUserSessionExpiredSessionWithoutRevocationIsDroppedAsBefore(t *testing.T) {
	t.Parallel()
	for name, ensure := range map[string]bool{"restore": false, "EnsureSessionIdCookie": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: true})
			f.session.retention = 3 * time.Hour
			f.expireFormerSession(t)
			f.session.user = principalWithSubject("alice")

			if ensure {
				require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
				require.Empty(t, f.session.session)
			} else {
				require.Empty(t, f.session.GetSessionId())
				f.requireExpiredSessionWarning(t)
			}

			require.True(t, f.sessionCookieCleared())
			cookie := f.writtenSessionCookie()
			require.Empty(t, cookie.Value)
		})
	}
}
