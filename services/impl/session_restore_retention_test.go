// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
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
// expired session retention, and a restored session whose record expired is
// renewed and adopted for its own subject within the retention, kept but not
// adopted for its own subject past it, and revoked for another subject. With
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

// expireFormerSessionBy moves the fixture's clock to past after the expiry
// of the seeded session record.
func (f *revocationFixture) expireFormerSessionBy(t *testing.T, past time.Duration) {
	t.Helper()
	record, err := f.memory.GetSession(context.Background(), formerSessionId)
	require.NoError(t, err)
	f.clock.now = record.Expires.Add(past)
	require.True(t, record.IsExpired(f.clock.now), "the former session has expired")
}

// adoptExpiredSession has the fixture's user session restore its session,
// through restore or through EnsureSessionIdCookie, and returns the session
// id it then holds and the error EnsureSessionIdCookie returned.
func (f *revocationFixture) adoptExpiredSession(ensure bool) (string, error) {
	if ensure {
		err := f.session.EnsureSessionIdCookie(context.Background())
		return f.session.session, err
	}
	return f.session.GetSessionId(), nil
}

// requireNoWarning asserts that nothing was logged as a warning.
func (f *revocationFixture) requireNoWarning(t *testing.T) {
	t.Helper()
	require.NotContains(t, f.logs.String(), "level=WARN")
}

// adoptionPaths names the two ways a request adopts the session of its
// session cookie.
var adoptionPaths = map[string]bool{"restore": false, "EnsureSessionIdCookie": true}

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

func TestUserSessionAdoptsTheOwnExpiredSessionWithinTheRetention(t *testing.T) {
	t.Parallel()
	for name, ensure := range adoptionPaths {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSession(t)
			before, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			f.session.user = principalWithSubject("alice")

			adopted, err := f.adoptExpiredSession(ensure)
			require.NoError(t, err)

			require.Equal(t, formerSessionId, adopted, "the own expired session is adopted")
			require.Equal(t, formerSessionId, f.session.GetSessionId())
			clients, err := f.session.GetClientList()
			require.NoError(t, err)
			require.Equal(t, []string{"client-a"}, clients, "the session's recorded clients are taken over")
			require.Equal(t, 1, f.sessions.reads, "the session is read once")
			require.Empty(t, f.stores.calls, "the own expired session is not revoked")
			f.requireNoWarning(t)

			record, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			require.Equal(t, f.clock.now, record.Renewed, "the record is renewed")
			require.Equal(t, f.clock.now.Add(sessionLifetime), record.Expires, "the record expires one session lifetime from now")
			require.Equal(t, before.Created, record.Created, "nothing else changes")
			require.Equal(t, before.SubjectID, record.SubjectID)
			require.Equal(t, before.ClientIDs, record.ClientIDs)

			cookie := f.writtenSessionCookie()
			require.NotNil(t, cookie, "the session cookie is written again")
			require.Equal(t, int((2 * sessionLifetime).Seconds()), cookie.MaxAge)
			require.Equal(t, formerSessionId, f.cookieSessionId(t, cookie))

			// The adopted session records new clients, and signing in again
			// continues it.
			require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))
			record, err = f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			require.Equal(t, []string{"client-a", "client-b"}, record.ClientIDs)
			f.signInOn(t, "alice", true)
		})
	}
}

func TestUserSessionAdoptsTheOwnExpiredSessionOnlyWithinTheRetention(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		retention time.Duration
		past      time.Duration
		adopted   bool
	}{
		"retention not set, at its end":     {past: sessionLifetime},
		"retention not set, past its end":   {past: sessionLifetime + time.Hour},
		"retention set, just within it":     {retention: 3 * time.Hour, past: 3*time.Hour - time.Second, adopted: true},
		"retention set, at its end":         {retention: 3 * time.Hour, past: 3 * time.Hour},
		"negative retention, past its end":  {retention: -time.Hour, past: sessionLifetime + time.Second},
		"negative retention, within it":     {retention: -time.Hour, past: sessionLifetime - time.Second, adopted: true},
		"retention set, well past its end":  {retention: 3 * time.Hour, past: 4 * time.Hour},
		"retention not set, just within it": {past: sessionLifetime - time.Second, adopted: true},
	}
	for name, tc := range cases {
		for path, ensure := range adoptionPaths {
			t.Run(name+", "+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{})
				f.session.retention = tc.retention
				f.expireFormerSessionBy(t, tc.past)
				before, err := f.memory.GetSession(context.Background(), formerSessionId)
				require.NoError(t, err)
				f.session.user = principalWithSubject("alice")

				adopted, err := f.adoptExpiredSession(ensure)
				require.NoError(t, err)

				require.Empty(t, f.stores.calls, "the own expired session is not revoked")
				if tc.adopted {
					require.Equal(t, formerSessionId, adopted)
					f.requireNoWarning(t)
					record, err := f.memory.GetSession(context.Background(), formerSessionId)
					require.NoError(t, err)
					require.Equal(t, f.clock.now, record.Renewed, "the record is renewed")
					require.Equal(t, f.clock.now.Add(sessionLifetime), record.Expires)
					maxAge := sessionLifetime + tc.retention
					if tc.retention <= 0 {
						maxAge = 2 * sessionLifetime
					}
					cookie := f.writtenSessionCookie()
					require.NotNil(t, cookie, "the session cookie is written again")
					require.Equal(t, int(maxAge.Seconds()), cookie.MaxAge)
					return
				}
				require.Empty(t, adopted, "a session past the retention is not adopted")
				require.Empty(t, f.session.GetSessionId())
				clients, err := f.session.GetClientList()
				require.NoError(t, err)
				require.Empty(t, clients)
				require.Equal(t, 1, f.sessions.reads, "the session is read once")
				require.False(t, f.sessionCookieWritten(), "the session cookie is kept")
				f.requireExpiredSessionWarning(t)
				record, err := f.memory.GetSession(context.Background(), formerSessionId)
				require.NoError(t, err)
				require.Equal(t, before, record, "the record is not renewed")
			})
		}
	}
}

// errSessionStoreReadOnly is the failure sessionNamingRenewStore reports.
var errSessionStoreReadOnly = errors.New("session store read-only")

// sessionNamingError is a store error whose text repeats the session id.
type sessionNamingError struct{ sessionId string }

func (e *sessionNamingError) Error() string {
	return errSessionStoreReadOnly.Error() + ": session " + e.sessionId
}

func (e *sessionNamingError) Unwrap() error { return errSessionStoreReadOnly }

// sessionNamingRenewStore fails to renew session records with an error
// that names the session.
type sessionNamingRenewStore struct{ sessionpkg.Store }

func (sessionNamingRenewStore) RenewSession(_ context.Context, sessionID string, _, _ time.Time) (*sessionpkg.Record, error) {
	return nil, &sessionNamingError{sessionId: sessionID}
}

func TestUserSessionKeepsTheCookieWhenTheOwnExpiredSessionCannotBeRenewed(t *testing.T) {
	t.Parallel()
	for name, ensure := range adoptionPaths {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSession(t)
			before, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			f.sessions.Store = sessionNamingRenewStore{Store: f.sessions.Store}
			f.session.user = principalWithSubject("alice")

			adopted, err := f.adoptExpiredSession(ensure)
			if ensure {
				require.Error(t, err, "EnsureSessionIdCookie returns the failure")
				require.NotContains(t, err.Error(), formerSessionId, "the error does not name the session")
				require.NotContains(t, err.Error(), "session store read-only")
				require.ErrorIs(t, err, errSessionStoreReadOnly, "the error unwraps to the store's error")
				var storeErr *sessionNamingError
				require.ErrorAs(t, err, &storeErr)
			} else {
				require.NoError(t, err)
			}

			require.Empty(t, adopted, "nothing is adopted")
			require.Empty(t, f.session.GetSessionId())
			clients, err := f.session.GetClientList()
			require.NoError(t, err)
			require.Empty(t, clients)
			require.Equal(t, 1, f.sessions.reads, "the session is read once")
			require.Nil(t, f.writtenSessionCookie(), "the session cookie is kept")
			require.Empty(t, f.stores.calls)
			require.NotNil(t, f.session.GetUser(), "the user stays")

			logs := f.logs.String()
			require.Equal(t, 1, strings.Count(logs, "level=WARN"), logs)
			require.Contains(t, logs, "cannot renew the expired session")
			require.Contains(t, logs, "errorType=")
			require.NotContains(t, logs, "session store read-only", "only the error type is logged")
			require.NotContains(t, logs, "reason=expired")
			require.NotContains(t, logs, formerSessionId)
			record, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			require.Equal(t, before, record, "the record is not renewed")
		})
	}
}

// The subject is compared before the retention: another subject's expired
// session is revoked past the retention too.
func TestUserSessionRevokesAnotherSubjectsExpiredSessionPastTheRetention(t *testing.T) {
	t.Parallel()
	for name, ensure := range adoptionPaths {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSessionBy(t, sessionLifetime+time.Hour)
			f.session.user = principalWithSubject("bob")
			f.stores.onCall = func() {
				require.False(t, f.sessionCookieCleared(), "grants are revoked before the session cookie is cleared")
			}

			adopted, err := f.adoptExpiredSession(ensure)
			require.NoError(t, err)

			require.Empty(t, adopted)
			require.Equal(t, allRemovals(formerSessionId), f.stores.calls)
			require.True(t, f.sessionCookieCleared())
			f.requireExpiredSessionWarning(t)
			f.requireFormerSessionKept(t)
		})
	}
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

func TestUserSessionEnsureRevokesAnotherSubjectsExpiredSession(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{})
	f.expireFormerSession(t)
	f.session.user = principalWithSubject("bob")
	f.stores.onCall = func() {
		require.False(t, f.sessionCookieCleared(), "grants are revoked before the session cookie is cleared")
	}

	require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))

	require.Empty(t, f.session.session, "the expired session is not adopted")
	require.Empty(t, f.session.clients)
	require.Equal(t, allRemovals(formerSessionId), f.stores.calls)
	require.True(t, f.sessionCookieCleared())
	f.requireExpiredSessionWarning(t)
	require.Empty(t, f.session.GetSessionId(), "a later restore in the request adopts nothing")
	f.requireExpiredSessionWarning(t)
	require.Equal(t, 1, f.sessions.reads, "the session is read once")
	f.requireFormerSessionKept(t)
}

// While the revocation is on, EnsureSessionIdCookie treats a request without
// an authenticated user as restore does: it reads nothing and keeps the
// cookie, unless the cookie cannot be unprotected.
func TestUserSessionEnsureKeepsTheCookieOfAnUnauthenticatedRequest(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		setup   revocationSetup
		expired bool
		cleared bool
	}{
		"an unexpired session":        {},
		"an expired session":          {expired: true},
		"a cookie that names nothing": {setup: revocationSetup{cookie: "not-a-protected-session-id"}, cleared: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, tc.setup)
			if tc.expired {
				f.expireFormerSession(t)
			}

			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))

			require.Empty(t, f.session.session)
			require.Empty(t, f.session.clients)
			require.Zero(t, f.sessions.reads, "the store is not read without an authenticated subject")
			require.Empty(t, f.stores.calls)
			require.Equal(t, tc.cleared, f.sessionCookieCleared())
			if !tc.cleared {
				require.False(t, f.sessionCookieWritten(), "the session cookie is kept")
			}
			f.requireNoWarning(t)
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

			before, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)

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
			require.Empty(t, f.session.clients, "the expired session's clients are not taken over")
			record, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			require.Equal(t, before, record, "the expired session is not renewed")
		})
	}
}

// interleavingRenewStore runs before, against the backing memory store, when
// a renewal reaches it, after the core read the record and before the store
// renews it: a request racing with the renewal of the same session.
type interleavingRenewStore struct {
	sessionpkg.Store
	before func(ctx context.Context, sessionID string)
}

func (s interleavingRenewStore) RenewSession(ctx context.Context, sessionID string, renewed, expires time.Time) (*sessionpkg.Record, error) {
	s.before(ctx, sessionID)
	return s.Store.RenewSession(ctx, sessionID, renewed, expires)
}

// renewalPaths names the ways a request continues its own session: signing
// in again on the live or the expired session, and adopting the expired
// session within the retention through restore or EnsureSessionIdCookie.
var renewalPaths = []string{"sign-in", "sign-in on the expired session", "restore", "EnsureSessionIdCookie"}

// continueOwnSession continues the fixture's former session for alice along
// path and returns the session id the user session then holds.
func (f *revocationFixture) continueOwnSession(t *testing.T, path string) string {
	t.Helper()
	switch path {
	case "sign-in":
		f.clock.now = f.clock.now.Add(30 * time.Minute)
	default:
		f.expireFormerSession(t)
	}
	switch path {
	case "sign-in", "sign-in on the expired session":
		created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
		require.NoError(t, err)
		return created
	default:
		f.session.user = principalWithSubject("alice")
		adopted, err := f.adoptExpiredSession(path == "EnsureSessionIdCookie")
		require.NoError(t, err)
		return adopted
	}
}

// A client recorded on the session after the core read it and before the
// renewal is kept by the renewal and taken over by the request, so signing
// out notifies its relying party (DW-603).
func TestUserSessionRenewalKeepsAClientAddedConcurrently(t *testing.T) {
	t.Parallel()
	for _, path := range renewalPaths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.sessions.Store = interleavingRenewStore{Store: f.sessions.Store, before: func(ctx context.Context, sessionID string) {
				require.NoError(t, f.memory.AddClientID(ctx, sessionID, "client-late"))
			}}

			require.Equal(t, formerSessionId, f.continueOwnSession(t, path), "the session is continued")

			clients, err := f.session.GetClientList()
			require.NoError(t, err)
			require.Equal(t, []string{"client-a", "client-late"}, clients, "the concurrently added client is taken over")
			record, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.NoError(t, err)
			require.Equal(t, []string{"client-a", "client-late"}, record.ClientIDs, "the renewal keeps the concurrently added client")
			require.Equal(t, f.clock.now, record.Renewed, "the record is renewed")
			require.Equal(t, f.clock.now.Add(sessionLifetime), record.Expires)
			require.Empty(t, f.stores.calls)
		})
	}
}

// A record removed after the core read it and before the renewal is not
// recreated: a sign-in starts a new session without the clients read, and a
// restored session is dropped as one whose record is missing.
func TestUserSessionRenewalOfARecordRemovedConcurrently(t *testing.T) {
	t.Parallel()
	for _, path := range renewalPaths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.sessions.Store = interleavingRenewStore{Store: f.sessions.Store, before: func(ctx context.Context, sessionID string) {
				require.NoError(t, f.memory.DeleteSession(ctx, sessionID))
			}}

			held := f.continueOwnSession(t, path)

			clients, err := f.session.GetClientList()
			require.NoError(t, err)
			require.Empty(t, clients, "the clients read are dropped")
			_, err = f.memory.GetSession(context.Background(), formerSessionId)
			require.ErrorIs(t, err, sessionpkg.ErrSessionNotFound, "the renewal creates no record")
			if strings.HasPrefix(path, "sign-in") {
				require.NotEmpty(t, held)
				require.NotEqual(t, formerSessionId, held, "the sign-in starts a new session")
				cookie := f.writtenSessionCookie()
				require.NotNil(t, cookie, "the session cookie is written")
				require.Equal(t, held, f.cookieSessionId(t, cookie))
			} else {
				require.Empty(t, held, "the session is not adopted")
				require.True(t, f.sessionCookieCleared())
			}
			require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), f.logs.String())
			require.NotContains(t, f.logs.String(), formerSessionId)
			require.Empty(t, f.stores.calls)
		})
	}
}
