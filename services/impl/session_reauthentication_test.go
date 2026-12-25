// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	sessionpkg "github.com/gonewx/wicket/session"
)

// While server-side sessions are enabled, a user who signs in again on the
// same browser continues the unexpired session, whether or not the grants of
// a browser session are revoked when another subject signs in on it, and
// restore and EnsureSessionIdCookie judge the session of a request alike.

// revocationModes names the two states of the revocation; the value is
// revocationSetup.noRevoker.
var revocationModes = map[string]bool{"revocation is on": false, "revocation is off": true}

// authenticateAs makes the request of the fixture carry the authentication
// ticket of subject.
func (f *revocationFixture) authenticateAs(t *testing.T, subject string) {
	t.Helper()
	f.session.handlerProvider = &recoveryHandlerProvider{handler: &recoveryHandler{result: &auth.Result{Principal: principalWithSubject(subject)}}}
	f.session.schemes = recoverySchemes(t)
}

// nextRequest returns the fixture of another request that carries the session
// cookie of the former session and the ticket of subject, over the same store.
func (f *revocationFixture) nextRequest(t *testing.T, subject string) *revocationFixture {
	t.Helper()
	next := newRevocationFixture(t, revocationSetup{noRecord: true, noRevoker: f.session.revoker == nil})
	next.memory = f.memory
	next.sessions.Store = f.memory
	next.clock.now = f.clock.now
	next.authenticateAs(t, subject)
	return next
}

// warnings returns the warnings logged so far, without their time.
func (f *revocationFixture) warnings() []string {
	var warnings []string
	for _, line := range strings.Split(f.logs.String(), "\n") {
		if _, rest, found := strings.Cut(line, "level=WARN "); found {
			warnings = append(warnings, rest)
		}
	}
	return warnings
}

func (f *revocationFixture) formerRecord(t *testing.T) *sessionpkg.Record {
	t.Helper()
	record, err := f.memory.GetSession(context.Background(), formerSessionId)
	require.NoError(t, err)
	return record
}

func (f *revocationFixture) sessionsOf(t *testing.T, subject string) []*sessionpkg.Record {
	t.Helper()
	records, err := f.memory.GetSessionsBySubjectID(context.Background(), subject)
	require.NoError(t, err)
	return records
}

func (f *revocationFixture) clientList(t *testing.T) []string {
	t.Helper()
	clients, err := f.session.GetClientList()
	require.NoError(t, err)
	return clients
}

func TestUserSessionSignInContinuesTheLiveSessionWithoutRevocation(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{noRevoker: true})
	seeded := f.formerRecord(t)
	seeded.DisplayName = "Alice"
	require.NoError(t, f.memory.UpdateSession(context.Background(), seeded))
	renewals := &renewCountingSessionStore{Store: f.sessions.Store}
	f.sessions.Store = renewals
	f.clock.now = f.clock.now.Add(30 * time.Minute)

	f.signInOn(t, "alice", true)

	want := *seeded
	want.Renewed = f.clock.now
	want.Expires = f.clock.now.Add(sessionLifetime)
	require.Equal(t, &want, f.formerRecord(t), "only the times of the record change")
	require.Len(t, f.sessionsOf(t, "alice"), 1, "no new session is recorded")
	cookie := f.writtenSessionCookie()
	require.Equal(t, formerSessionId, cookie.Value)
	require.Equal(t, int(sessionLifetime.Seconds()), cookie.MaxAge)
	require.Equal(t, []string{"client-a"}, f.clientList(t))

	f.signInOn(t, "alice", true)

	require.Equal(t, 1, f.sessions.reads, "the former session is read once")
	require.Equal(t, 1, renewals.renewals, "the former session is renewed once")
	require.Len(t, f.recorder.Header().Values("Set-Cookie"), 1, "the session cookie is written once")
	require.Empty(t, f.stores.calls)
	require.Empty(t, f.warnings())
}

func TestUserSessionSignInStartsANewSessionWhenTheFormerExpired(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{noRevoker: true})
	f.expireFormerSession(t)
	before := f.formerRecord(t)

	f.signIn(t, "alice")

	require.Equal(t, before, f.formerRecord(t), "the expired session is not renewed")
	require.Empty(t, f.clientList(t))
	require.Empty(t, f.stores.calls)
}

func TestUserSessionSignInAfterRemovalStartsANewSession(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		for _, subject := range []string{"alice", "bob"} {
			t.Run(mode+"/"+subject, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
				before := f.formerRecord(t)
				require.NoError(t, f.session.RemoveSessionIdCookie())

				f.signIn(t, subject)

				require.Equal(t, before, f.formerRecord(t), "the ended session is not renewed")
				require.Empty(t, f.clientList(t))
				if noRevoker {
					require.Zero(t, f.sessions.reads, "the ended session is not read")
				}
				if subject == "bob" && !noRevoker {
					require.Equal(t, allRemovals(formerSessionId), f.stores.calls, "the ended session's grants are revoked")
				} else {
					require.Empty(t, f.stores.calls)
				}
			})
		}
	}
}

func TestUserSessionSignInStartsANewSessionWhenTheRecordIsRemoved(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode+"/before the read", func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			require.NoError(t, f.memory.DeleteSession(context.Background(), formerSessionId))

			f.signIn(t, "alice")

			_, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.ErrorIs(t, err, sessionpkg.ErrSessionNotFound, "the record is not recreated")
			require.Empty(t, f.stores.calls)
		})
		t.Run(mode+"/after the read", func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			f.sessions.Store = interleavingRenewStore{Store: f.sessions.Store, before: func(ctx context.Context, sessionID string) {
				require.NoError(t, f.memory.DeleteSession(ctx, sessionID))
			}}

			f.signIn(t, "alice")

			_, err := f.memory.GetSession(context.Background(), formerSessionId)
			require.ErrorIs(t, err, sessionpkg.ErrSessionNotFound, "the record is not recreated")
			require.Empty(t, f.clientList(t), "the clients read are dropped")
			require.Len(t, f.warnings(), 1)
			require.Contains(t, f.warnings()[0], "the former session no longer exists")
			require.Contains(t, f.warnings()[0], "may not notify the relying parties")
			require.NotContains(t, f.logs.String(), formerSessionId)
			require.Empty(t, f.stores.calls)
		})
	}
}

func TestUserSessionSignInByAnotherSubjectStartsWithNoClients(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			f.authenticateAs(t, "alice")
			require.Equal(t, []string{"client-a"}, f.clientList(t), "alice's session is restored first")

			f.signIn(t, "bob")

			require.Empty(t, f.clientList(t))
			records := f.sessionsOf(t, "bob")
			require.Len(t, records, 1)
			require.Empty(t, records[0].ClientIDs)
			require.Equal(t, []string{"client-a"}, f.formerRecord(t).ClientIDs)
		})
	}
}

func TestUserSessionConcurrentReauthenticationKeepsOneSession(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			const requests = 32
			want := []string{"client-a"}
			tabs := make([]*revocationFixture, requests)
			for i := range tabs {
				tabs[i] = f.nextRequest(t, "alice")
				want = append(want, fmt.Sprintf("client-%d", i))
			}
			ids := make([]string, requests)
			errs := make([]error, requests)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i, tab := range tabs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					ids[i], errs[i] = tab.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
					if errs[i] == nil {
						errs[i] = tab.session.AddClientId(context.Background(), fmt.Sprintf("client-%d", i))
					}
				}()
			}
			close(start)
			wg.Wait()

			for i := range tabs {
				require.NoError(t, errs[i])
				require.Equal(t, formerSessionId, ids[i])
			}
			require.Len(t, f.sessionsOf(t, "alice"), 1)
			require.ElementsMatch(t, want, f.formerRecord(t).ClientIDs, "no client recorded concurrently is lost")
		})
	}
}

// restoreOutcome is what a request can tell about the way its session was
// judged.
type restoreOutcome struct {
	session  string
	clients  []string
	cookies  []string
	revoked  []string
	warnings []string
	reads    int
	// judgedAgain reports whether the store is read again later in the
	// request, once it is available and alice is authenticated.
	judgedAgain bool
}

func TestUserSessionRestorePathsAgree(t *testing.T) {
	t.Parallel()
	type want struct {
		adopted bool
		// cookie is "kept", "cleared" or "written".
		cookie      string
		revoked     bool
		warning     string
		reads       int
		judgedAgain bool
		err         string
	}
	readErr := errors.New("session store unavailable")
	cases := map[string]struct {
		setup   revocationSetup
		subject string
		arrange func(t *testing.T, f *revocationFixture)
		on, off *want
	}{
		"no session cookie": {
			setup: revocationSetup{noCookie: true}, subject: "alice",
			on: &want{cookie: "kept"}, off: &want{cookie: "kept"},
		},
		"a cookie that cannot be unprotected": {
			setup: revocationSetup{cookie: "not-a-protected-session-id"}, subject: "alice",
			on: &want{cookie: "cleared"},
		},
		"an anonymous request with a cookie that cannot be unprotected": {
			setup: revocationSetup{cookie: "not-a-protected-session-id"},
			on:    &want{cookie: "cleared"},
		},
		"an anonymous request": {
			on: &want{cookie: "kept", judgedAgain: true}, off: &want{cookie: "kept", judgedAgain: true},
		},
		"the own session": {
			subject: "alice",
			on:      &want{adopted: true, cookie: "kept", reads: 1}, off: &want{adopted: true, cookie: "kept", reads: 1},
		},
		"another subject": {
			subject: "bob",
			on:      &want{cookie: "cleared", revoked: true, reads: 1}, off: &want{cookie: "cleared", reads: 1},
		},
		"a missing record": {
			setup: revocationSetup{noRecord: true}, subject: "alice",
			on:  &want{cookie: "cleared", warning: "reason=not_found", reads: 1},
			off: &want{cookie: "cleared", warning: "reason=not_found", reads: 1},
		},
		"the own expired session": {
			subject: "alice",
			arrange: func(t *testing.T, f *revocationFixture) { f.expireFormerSession(t) },
			on:      &want{adopted: true, cookie: "written", reads: 1},
			off:     &want{cookie: "cleared", warning: "reason=expired", reads: 1},
		},
		"the own expired session past the retention": {
			subject: "alice",
			arrange: func(t *testing.T, f *revocationFixture) { f.expireFormerSessionBy(t, 2*sessionLifetime) },
			on:      &want{cookie: "kept", warning: "reason=expired", reads: 1},
			off:     &want{cookie: "cleared", warning: "reason=expired", reads: 1},
		},
		"the expired session of another subject": {
			subject: "bob",
			arrange: func(t *testing.T, f *revocationFixture) { f.expireFormerSession(t) },
			on:      &want{cookie: "cleared", revoked: true, warning: "reason=expired", reads: 1},
			off:     &want{cookie: "cleared", warning: "reason=expired", reads: 1},
		},
		"a failing read": {
			setup: revocationSetup{readErr: readErr}, subject: "alice",
			on:  &want{cookie: "kept", warning: "cannot load session", reads: 1, judgedAgain: true, err: "load session: *errors.errorString"},
			off: &want{cookie: "kept", warning: "cannot load session", reads: 1, judgedAgain: true, err: "load session: *errors.errorString"},
		},
		"an expired session that cannot be renewed": {
			subject: "alice",
			arrange: func(t *testing.T, f *revocationFixture) {
				f.expireFormerSession(t)
				f.sessions.Store = failingRenewSessionStore{Store: f.sessions.Store}
			},
			on: &want{cookie: "kept", warning: "cannot renew the expired session", reads: 1, err: "restore session: renew expired session: *errors.errorString"},
		},
	}
	for name, tc := range cases {
		for mode, noRevoker := range revocationModes {
			expected := tc.on
			if noRevoker {
				expected = tc.off
			}
			if expected == nil {
				continue
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				outcomes := map[string]restoreOutcome{}
				for path, ensure := range adoptionPaths {
					setup := tc.setup
					setup.noRevoker = noRevoker
					f := newRevocationFixture(t, setup)
					if tc.arrange != nil {
						tc.arrange(t, f)
					}
					if tc.subject != "" {
						f.session.user = principalWithSubject(tc.subject)
					}

					_, err := f.adoptExpiredSession(ensure)

					if ensure && expected.err != "" {
						require.EqualError(t, err, expected.err)
					} else {
						require.NoError(t, err, path)
					}
					outcome := restoreOutcome{
						session:  f.session.session,
						clients:  append([]string(nil), f.session.clients...),
						cookies:  f.recorder.Header().Values("Set-Cookie"),
						revoked:  append([]string(nil), f.stores.calls...),
						warnings: f.warnings(),
						reads:    f.sessions.reads,
					}
					switch expected.cookie {
					case "kept":
						require.False(t, f.sessionCookieWritten(), path)
					case "cleared":
						require.True(t, f.sessionCookieCleared(), path)
					case "written":
						require.Equal(t, formerSessionId, f.cookieSessionId(t, f.writtenSessionCookie()), path)
					}

					// The failure of a renewal is not retried, and
					// EnsureSessionIdCookie still reports it.
					if expected.err != "" && !expected.judgedAgain {
						require.EqualError(t, f.session.EnsureSessionIdCookie(context.Background()), expected.err, path)
					}
					f.sessions.err = nil
					f.session.user = principalWithSubject("alice")
					_ = f.session.GetSessionId()
					outcome.judgedAgain = f.sessions.reads > outcome.reads
					outcomes[path] = outcome
				}

				got := outcomes["restore"]
				require.Equal(t, got, outcomes["EnsureSessionIdCookie"], "both paths judge alike")
				if expected.adopted {
					require.Equal(t, formerSessionId, got.session)
					require.Equal(t, []string{"client-a"}, got.clients)
				} else {
					require.Empty(t, got.session)
					require.Empty(t, got.clients)
				}
				if expected.revoked {
					require.Equal(t, allRemovals(formerSessionId), got.revoked)
				} else {
					require.Empty(t, got.revoked)
				}
				if expected.warning == "" {
					require.Empty(t, got.warnings)
				} else {
					require.Len(t, got.warnings, 1)
					require.Contains(t, got.warnings[0], expected.warning)
					require.NotContains(t, got.warnings[0], formerSessionId)
				}
				require.Equal(t, expected.reads, got.reads)
				require.Equal(t, expected.judgedAgain, got.judgedAgain)
			})
		}
	}
}

// contextCheckingSessionStore fails a read whose context is done, as a store
// over a database does.
type contextCheckingSessionStore struct{ sessionpkg.Store }

func (s contextCheckingSessionStore) GetSession(ctx context.Context, sessionID string) (*sessionpkg.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Store.GetSession(ctx, sessionID)
}

func TestUserSessionRestoresAfterAFailedStoreRead(t *testing.T) {
	t.Parallel()
	requireRestored := func(t *testing.T, f *revocationFixture) {
		t.Helper()
		require.Equal(t, formerSessionId, f.session.GetSessionId())
		require.Equal(t, []string{"client-a"}, f.clientList(t))
		require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
		require.False(t, f.sessionCookieWritten())
		require.Empty(t, f.stores.calls)
	}
	for mode, noRevoker := range revocationModes {
		for path, ensure := range adoptionPaths {
			t.Run(mode+"/"+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker, readErr: errSessionStoreReadOnly})
				f.authenticateAs(t, "alice")

				for range 2 {
					adopted, err := f.adoptExpiredSession(ensure)
					if ensure {
						require.ErrorIs(t, err, errSessionStoreReadOnly)
					}
					require.Empty(t, adopted)
				}
				require.Len(t, f.warnings(), 2, "each failed read is logged")

				f.sessions.err = nil
				requireRestored(t, f)
				require.Len(t, f.warnings(), 2)
			})
		}
		t.Run(mode+"/a cancelled context", func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			f.sessions.Store = contextCheckingSessionStore{Store: f.sessions.Store}
			f.authenticateAs(t, "alice")
			cancelled, cancel := context.WithCancel(context.Background())
			cancel()

			require.ErrorIs(t, f.session.EnsureSessionIdCookie(cancelled), context.Canceled)
			require.Empty(t, f.session.session)

			requireRestored(t, f)
		})
	}
}

func TestUserSessionRestoresOnceTheSubjectIsAuthenticated(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		for path, ensure := range adoptionPaths {
			t.Run(mode+"/"+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})

				adopted, err := f.adoptExpiredSession(ensure)
				require.NoError(t, err)
				require.Empty(t, adopted)
				require.Zero(t, f.sessions.reads, "the store is not read without an authenticated subject")
				require.False(t, f.sessionCookieWritten(), "the session cookie is kept")
				require.Empty(t, f.logs.String())

				f.authenticateAs(t, "alice")
				require.Equal(t, formerSessionId, f.session.GetSessionId())
				require.Equal(t, []string{"client-a"}, f.clientList(t))
				require.Equal(t, 1, f.sessions.reads)
			})
		}
	}
}

func TestUserSessionRenewalFailureLeavesTheFormerSessionUsable(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			before := f.formerRecord(t)
			f.sessions.Store = failingRenewSessionStore{Store: f.sessions.Store}

			created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)

			require.EqualError(t, err, "create session: renew session: *errors.errorString")
			require.ErrorIs(t, err, errSessionStoreReadOnly)
			require.Empty(t, created)
			require.Nil(t, f.writtenSessionCookie(), "no session cookie is written")
			require.Len(t, f.sessionsOf(t, "alice"), 1, "no new session is recorded")
			require.Equal(t, before, f.formerRecord(t))
			require.Empty(t, f.stores.calls)

			next := f.nextRequest(t, "alice")
			require.Equal(t, formerSessionId, next.session.GetSessionId(), "the next request restores the former session")
			require.Equal(t, []string{"client-a"}, next.clientList(t))
		})
	}
}

func TestUserSessionFailedSignInByAnotherSubjectReportsNoClients(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		for name, restoredFirst := range map[string]bool{"restored before the sign-in": true, "not restored before the sign-in": false} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
				f.sessions.Store = failingCreateSessionStore{Store: f.sessions.Store}
				f.authenticateAs(t, "alice")
				if restoredFirst {
					require.Equal(t, []string{"client-a"}, f.clientList(t))
				}

				_, err := f.session.CreateSessionId(context.Background(), principalWithSubject("bob"), nil)
				require.ErrorIs(t, err, errSessionStoreFull)

				require.Empty(t, f.clientList(t))
				require.Empty(t, f.session.GetSessionId())
				require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
				require.Empty(t, f.session.GetSessionId())
			})
		}
	}
}

func TestUserSessionRestoreDropsASessionRemovedBeforeRenewal(t *testing.T) {
	t.Parallel()
	for path, ensure := range adoptionPaths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSession(t)
			f.sessions.Store = interleavingRenewStore{Store: f.sessions.Store, before: func(ctx context.Context, sessionID string) {
				require.NoError(t, f.memory.DeleteSession(ctx, sessionID))
			}}
			f.session.user = principalWithSubject("alice")

			adopted, err := f.adoptExpiredSession(ensure)

			require.NoError(t, err)
			require.Empty(t, adopted)
			require.Empty(t, f.clientList(t))
			require.True(t, f.sessionCookieCleared())
			require.Len(t, f.warnings(), 1)
			require.Contains(t, f.warnings()[0], "reason=not_found")
			require.NotContains(t, f.logs.String(), formerSessionId)
			require.Empty(t, f.sessionsOf(t, "alice"), "the record is not recreated")
			require.Equal(t, 1, f.sessions.reads)
			require.Empty(t, f.stores.calls)
		})
	}
}

func TestUserSessionSignInKeepsClientsInMemoryWithoutServerSideSessions(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t, revocationSetup{sessionsDisabled: true})
	require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))

	first, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
	require.NoError(t, err)
	require.NotEqual(t, formerSessionId, first)

	require.Equal(t, []string{"client-b"}, f.clientList(t))
	require.Zero(t, f.sessions.reads)
	require.False(t, f.sessionCookieWritten())
}

func TestUserSessionEnsureDoesNotReadoptARemovedSession(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode+"/removed", func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			f.authenticateAs(t, "alice")
			require.NoError(t, f.session.RemoveSessionIdCookie())

			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))

			require.Empty(t, f.session.GetSessionId())
			require.Empty(t, f.clientList(t))
			require.Zero(t, f.sessions.reads)
		})
		t.Run(mode+"/removed after a failed read", func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker, readErr: errSessionStoreReadOnly})
			f.authenticateAs(t, "alice")
			require.ErrorIs(t, f.session.EnsureSessionIdCookie(context.Background()), errSessionStoreReadOnly)
			require.NoError(t, f.session.RemoveSessionIdCookie())
			f.sessions.err = nil
			f.sessions.reads = 0

			require.Empty(t, f.session.GetSessionId())
			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
			require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))

			require.Empty(t, f.session.GetSessionId())
			require.Zero(t, f.sessions.reads)
			require.Equal(t, []string{"client-a"}, f.formerRecord(t).ClientIDs, "the ended session records no client")
		})
	}
}

func TestUserSessionEnsureWithoutARequestDoesNotBlockRestore(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
			f.authenticateAs(t, "alice")
			current := f.session.accessor.(*recordingAccessor)
			request := current.req
			current.req = nil

			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
			require.Empty(t, f.session.GetSessionId())

			current.req = request
			require.Equal(t, formerSessionId, f.session.GetSessionId())
			require.Equal(t, []string{"client-a"}, f.clientList(t))
		})
	}
}

// recordClientsWhileTheStoreFails has the request record clients while the
// session store cannot be read, and brings the store back afterwards.
func (f *revocationFixture) recordClientsWhileTheStoreFails(t *testing.T, clients ...string) {
	t.Helper()
	f.sessions.err = errSessionStoreReadOnly
	for _, client := range clients {
		require.NoError(t, f.session.AddClientId(context.Background(), client))
	}
	require.Empty(t, f.session.session)
	f.sessions.err = nil
	f.logs.Reset()
}

// A client recorded before the session could be restored is written to the
// session once it is, so signing out notifies its relying party.
func TestUserSessionRestoreRecordsTheClientsOfAFailedRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		noRevoker bool
		expired   bool
	}{
		"revocation is on":                     {},
		"revocation is off":                    {noRevoker: true},
		"revocation is on, an expired session": {expired: true},
	} {
		for path, ensure := range adoptionPaths {
			t.Run(name+"/"+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: tc.noRevoker})
				if tc.expired {
					f.expireFormerSession(t)
				}
				f.authenticateAs(t, "alice")
				f.recordClientsWhileTheStoreFails(t, "client-b", "client-a", "client-c")

				adopted, err := f.adoptExpiredSession(ensure)

				require.NoError(t, err)
				require.Equal(t, formerSessionId, adopted)
				want := []string{"client-a", "client-b", "client-c"}
				require.Equal(t, want, f.clientList(t))
				require.Equal(t, want, f.formerRecord(t).ClientIDs)
				require.Empty(t, f.warnings())
				require.Empty(t, f.stores.calls)
			})
		}
	}
}

// refusingClientStore fails to record the client refused.
type refusingClientStore struct {
	sessionpkg.Store
	refused string
}

func (s refusingClientStore) AddClientID(ctx context.Context, sessionID, clientID string) error {
	if clientID == s.refused {
		return &sessionNamingError{sessionId: sessionID}
	}
	return s.Store.AddClientID(ctx, sessionID, clientID)
}

func TestUserSessionRestoreSurvivesAFailureToRecordAClient(t *testing.T) {
	t.Parallel()
	for mode, noRevoker := range revocationModes {
		for path, ensure := range adoptionPaths {
			t.Run(mode+"/"+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: noRevoker})
				f.sessions.Store = refusingClientStore{Store: f.sessions.Store, refused: "client-b"}
				f.authenticateAs(t, "alice")
				f.recordClientsWhileTheStoreFails(t, "client-b", "client-c")

				adopted, err := f.adoptExpiredSession(ensure)

				require.NoError(t, err, "the request does not fail")
				require.Equal(t, formerSessionId, adopted)
				require.Equal(t, []string{"client-a", "client-b", "client-c"}, f.clientList(t))
				require.Equal(t, []string{"client-a", "client-c"}, f.formerRecord(t).ClientIDs, "the other clients are recorded")
				require.Len(t, f.warnings(), 1)
				require.Contains(t, f.warnings()[0], "failed to persist client id to session store")
				require.Contains(t, f.warnings()[0], "clientId=client-b")
				require.NotContains(t, f.logs.String(), formerSessionId)
			})
		}
	}
}

func TestUserSessionRestoreRecordsNoClientInAnotherSubjectsSession(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		noRevoker bool
		expired   bool
	}{
		"revocation is on":                      {},
		"revocation is off":                     {noRevoker: true},
		"revocation is on, an expired session":  {expired: true},
		"revocation is off, an expired session": {noRevoker: true, expired: true},
	} {
		for path, ensure := range adoptionPaths {
			t.Run(name+"/"+path, func(t *testing.T) {
				t.Parallel()
				f := newRevocationFixture(t, revocationSetup{noRevoker: tc.noRevoker})
				if tc.expired {
					f.expireFormerSession(t)
				}
				before := f.formerRecord(t)
				f.authenticateAs(t, "bob")
				f.recordClientsWhileTheStoreFails(t, "client-b")

				adopted, err := f.adoptExpiredSession(ensure)

				require.NoError(t, err)
				require.Empty(t, adopted)
				require.Equal(t, before, f.formerRecord(t), "alice's session is left as it was")
				require.True(t, f.sessionCookieCleared())
			})
		}
	}
}

// The failure to renew an expired session is no longer reported once the
// request signed a user in or ended the session.
func TestUserSessionEnsureForgetsTheRenewalFailure(t *testing.T) {
	t.Parallel()
	for name, next := range map[string]func(t *testing.T, f *revocationFixture){
		"after a sign-in": func(t *testing.T, f *revocationFixture) { f.signInOn(t, "alice", true) },
		"after the removal": func(t *testing.T, f *revocationFixture) {
			require.NoError(t, f.session.RemoveSessionIdCookie())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, revocationSetup{})
			f.expireFormerSession(t)
			f.authenticateAs(t, "alice")
			working := f.sessions.Store
			f.sessions.Store = failingRenewSessionStore{Store: working}
			require.ErrorIs(t, f.session.EnsureSessionIdCookie(context.Background()), errSessionStoreReadOnly)
			f.sessions.Store = working

			next(t, f)

			require.NoError(t, f.session.EnsureSessionIdCookie(context.Background()))
		})
	}
}
