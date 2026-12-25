// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/sessionstate"
	sessionpkg "github.com/gonewx/wicket/session"
)

const (
	sessionCookie = "wicket.session"
	stateCookie   = "wicket.session.state"
)

// browserSetup describes the request of a browser: the cookies it carries and
// the record of the session its session cookie names.
type browserSetup struct {
	revoking  bool
	configure func(*config_options.WicketOptions)
	// noCookies sends neither cookie; the record is seeded all the same.
	noCookies bool
	// session replaces the session cookie value.
	session string
	// states are the values of the state cookies sent; nil sends none.
	states []string
	// subject is the authenticated user of the request, if any.
	subject string
	// expires is when the record expires, relative to now; zero means in an
	// hour, and with noExpiry it never does.
	expires  time.Duration
	noExpiry bool
	noRecord bool
	readErr  error
	renewErr error
}

type browserFixture struct {
	recorder *httptest.ResponseRecorder
	memory   *sessionpkg.MemoryStore
	stores   *sessionGrantStores
	reads    *countingSessionStore
	session  *UserSession
}

// renewalFailingStore fails renewals with err when it is set.
type renewalFailingStore struct {
	sessionpkg.Store
	err error
}

func (s *renewalFailingStore) RenewSession(ctx context.Context, sessionID string, renewed, expires time.Time) (*sessionpkg.Record, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.RenewSession(ctx, sessionID, renewed, expires)
}

func newBrowserFixture(t *testing.T, setup browserSetup) *browserFixture {
	t.Helper()
	clock := newSessionStateClock()
	memory := sessionpkg.NewMemoryStore(clock)
	if !setup.noRecord {
		record := &sessionpkg.Record{SessionID: formerSessionId, SubjectID: "alice", Created: clock.Now(), Renewed: clock.Now()}
		if !setup.noExpiry {
			expires := setup.expires
			if expires == 0 {
				expires = time.Hour
			}
			record.Expires = clock.Now().Add(expires)
		}
		require.NoError(t, memory.CreateSession(context.Background(), record))
	}
	options := config_options.NewWicketOptions()
	options.ServerSideSessions.Enabled = true
	options.ServerSideSessions.SessionLifetime = sessionLifetime
	if setup.configure != nil {
		setup.configure(options)
	}

	protector := newTaggingProtector()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if !setup.noCookies {
		value := setup.session
		switch {
		case value != "":
		case setup.revoking:
			value = protectedSessionCookie(protector, formerSessionId)
		default:
			value = formerSessionId
		}
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
	}
	for _, state := range setup.states {
		request.AddCookie(&http.Cookie{Name: stateCookie, Value: state})
	}
	f := &browserFixture{
		recorder: httptest.NewRecorder(),
		memory:   memory,
		stores:   &sessionGrantStores{fail: map[string]error{}},
	}
	f.reads = &countingSessionStore{Store: memory, err: setup.readErr}
	store := &renewalFailingStore{Store: f.reads, err: setup.renewErr}
	logger := slog.New(slog.DiscardHandler)
	f.session = NewUserSession(&recordingAccessor{req: request, rw: f.recorder}, nil, options, clock, nil, logger, nil, store)
	if setup.subject != "" {
		f.session.user = principalWithSubject(setup.subject)
	}
	if setup.revoking {
		f.session.SetSessionGrantRevoker(f.stores.revoker(&bytes.Buffer{}), protector)
	}
	return f
}

func (f *browserFixture) cookies() []*http.Cookie {
	return (&http.Response{Header: f.recorder.Header()}).Cookies()
}

// writes tells what the response does to the two cookies, in order.
func (f *browserFixture) writes() []string {
	got := []string{}
	for _, cookie := range f.cookies() {
		kind := map[string]string{sessionCookie: "session", stateCookie: "state"}[cookie.Name]
		switch {
		case cookie.MaxAge < 0:
			kind += " cleared"
		case cookie.Name == stateCookie && cookie.Value == sessionstate.BrowserState(formerSessionId):
			kind += fmt.Sprintf(" former %d", cookie.MaxAge)
		case cookie.Name == stateCookie && f.session.session != "" && cookie.Value == sessionstate.BrowserState(f.session.session):
			kind += fmt.Sprintf(" new %d", cookie.MaxAge)
		default:
			kind += " set"
		}
		got = append(got, kind)
	}
	return got
}

func signInAs(subject string) func(*testing.T, *UserSession) {
	return func(t *testing.T, session *UserSession) {
		_, err := session.CreateSessionId(context.Background(), principalWithSubject(subject), nil)
		require.NoError(t, err)
	}
}

func removeSession(t *testing.T, session *UserSession) {
	require.NoError(t, session.RemoveSessionIdCookie())
}

func restoreSession(_ *testing.T, session *UserSession) { session.GetSessionId() }

func TestStateCookieFollowsTheSessionCookie(t *testing.T) {
	t.Parallel()

	former := sessionstate.BrowserState(formerSessionId)
	stale := sessionstate.BrowserState("another session")
	written := []string{"session set", "state former 86400"}
	replaced := []string{"session set", "state new 86400"}
	cleared := []string{"session cleared", "state cleared"}
	unreadable := errors.New("store down")
	const both, on, off = "", "on", "off"
	for name, tc := range map[string]struct {
		// revocation limits the row to the revocation being on or off.
		revocation string
		setup      browserSetup
		act        func(*testing.T, *UserSession)
		want       []string
	}{
		"first sign-in":            {both, browserSetup{noCookies: true, noRecord: true}, signInAs("alice"), replaced},
		"same user signs in again": {both, browserSetup{states: []string{former}}, signInAs("alice"), written},
		"another user signs in":    {both, browserSetup{states: []string{former}}, signInAs("bob"), replaced},
		"sign-out":                 {both, browserSetup{states: []string{former}, subject: "alice"}, removeSession, cleared},
		"sign-out, then sign-in": {both, browserSetup{states: []string{former}, subject: "alice"}, func(t *testing.T, session *UserSession) {
			removeSession(t, session)
			signInAs("alice")(t, session)
		}, append(append([]string{}, cleared...), replaced...)},
		"restored, state missing":           {both, browserSetup{subject: "alice"}, restoreSession, []string{"state former 3600"}},
		"restored, state differs":           {both, browserSetup{states: []string{stale}, subject: "alice"}, restoreSession, []string{"state former 3600"}},
		"restored, state right":             {both, browserSetup{states: []string{former}, subject: "alice"}, restoreSession, []string{}},
		"restored, state right among more":  {both, browserSetup{states: []string{stale, former}, subject: "alice"}, restoreSession, []string{}},
		"restored, record without expiry":   {both, browserSetup{subject: "alice", noExpiry: true}, restoreSession, []string{"state former 86400"}},
		"restored, less than a second left": {both, browserSetup{subject: "alice", expires: 300 * time.Millisecond}, restoreSession, []string{"state former 1"}},
		"expired within the retention":      {on, browserSetup{subject: "alice", expires: -time.Hour}, restoreSession, written},
		"expired past the retention":        {on, browserSetup{subject: "alice", expires: -2 * sessionLifetime, states: []string{former}}, restoreSession, []string{}},
		"expired, another user":             {on, browserSetup{subject: "bob", expires: -time.Hour, states: []string{former}}, restoreSession, cleared},
		"expired":                           {off, browserSetup{subject: "alice", expires: -time.Hour, states: []string{former}}, restoreSession, cleared},
		"record missing":                    {both, browserSetup{subject: "alice", noRecord: true, states: []string{former}}, restoreSession, cleared},
		"record of another user":            {both, browserSetup{subject: "bob", states: []string{former}}, restoreSession, cleared},
		"session cookie not protected":      {on, browserSetup{subject: "alice", session: formerSessionId, states: []string{former}}, restoreSession, cleared},
		"store cannot be read":              {both, browserSetup{subject: "alice", readErr: unreadable, states: []string{stale}}, restoreSession, []string{}},
		"expired session cannot be renewed": {on, browserSetup{subject: "alice", expires: -time.Hour, renewErr: unreadable, states: []string{stale}}, restoreSession, []string{}},
		"no authenticated user":             {both, browserSetup{states: []string{stale}}, restoreSession, []string{}},
	} {
		for _, revocation := range []string{on, off} {
			if tc.revocation != both && tc.revocation != revocation {
				continue
			}
			t.Run(name+", revocation "+revocation, func(t *testing.T) {
				t.Parallel()
				setup := tc.setup
				setup.revoking = revocation == on
				f := newBrowserFixture(t, setup)
				tc.act(t, f.session)
				require.Equal(t, tc.want, f.writes())
			})
		}
	}
}

// While no state cookie may be written, one that belongs to another session
// is not left behind.
func TestDisabledStateCookieRemovesForeignValues(t *testing.T) {
	t.Parallel()

	former := sessionstate.BrowserState(formerSessionId)
	stale := sessionstate.BrowserState("another session")
	for reason, configure := range map[string]func(*config_options.WicketOptions){
		"disabled":     func(o *config_options.WicketOptions) { o.ServerSideSessions.DisableCheckSessionState = true },
		"endpoint off": func(o *config_options.WicketOptions) { o.Endpoints.EnableCheckSessionEndpoint = false },
	} {
		for name, tc := range map[string]struct {
			states []string
			act    func(*testing.T, *UserSession)
			want   []string
		}{
			"restored, none":           {nil, restoreSession, []string{}},
			"restored, matching":       {[]string{former}, restoreSession, []string{}},
			"restored, one of another": {[]string{stale}, restoreSession, []string{"state cleared"}},
			"signed in, none":          {nil, signInAs("alice"), []string{"session set"}},
			"signed in, matching":      {[]string{former}, signInAs("alice"), []string{"session set"}},
			"another user signed in":   {[]string{former}, signInAs("bob"), []string{"session set", "state cleared"}},
			"signed out":               {[]string{former}, removeSession, []string{"session cleared", "state cleared"}},
		} {
			for _, revoking := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, revoking %t", reason, name, revoking), func(t *testing.T) {
					t.Parallel()
					f := newBrowserFixture(t, browserSetup{revoking: revoking, configure: configure, states: tc.states, subject: "alice"})
					tc.act(t, f.session)
					require.Equal(t, tc.want, f.writes())
				})
			}
		}
	}
}

func TestStateCookieHoldsNoSessionId(t *testing.T) {
	t.Parallel()

	for _, revoking := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoking %t", revoking), func(t *testing.T) {
			t.Parallel()
			f := newBrowserFixture(t, browserSetup{revoking: revoking, noCookies: true, noRecord: true})
			signInAs("alice")(t, f.session)
			cookies := f.cookies()
			require.Len(t, cookies, 2)
			require.True(t, cookies[0].HttpOnly, "the session cookie stays out of reach of scripts")
			require.False(t, cookies[1].HttpOnly)
			require.Equal(t, stateCookie, cookies[1].Name)
			require.NotEmpty(t, cookies[1].Value)
			require.NotContains(t, cookies[1].Value, f.session.session)
			require.NotEqual(t, cookies[0].Value, cookies[1].Value)
			decoded, err := base64.RawURLEncoding.DecodeString(cookies[1].Value)
			require.NoError(t, err)
			require.NotContains(t, string(decoded), f.session.session)
		})
	}
}

// The state cookie, or its value sent as the session cookie, neither restores
// nor continues a session, and does not revoke its grants.
func TestStateCookieIsNoSessionCredential(t *testing.T) {
	t.Parallel()

	former := sessionstate.BrowserState(formerSessionId)
	for name, setup := range map[string]browserSetup{
		"state cookie alone":      {noCookies: true, states: []string{former}},
		"value as session cookie": {session: former, states: []string{former}},
	} {
		for _, revoking := range []bool{false, true} {
			for _, subject := range []string{"alice", "bob"} {
				t.Run(fmt.Sprintf("%s, revoking %t, %s", name, revoking, subject), func(t *testing.T) {
					t.Parallel()
					setup := setup
					setup.revoking = revoking
					setup.subject = subject
					restored := newBrowserFixture(t, setup)
					require.Empty(t, restored.session.GetSessionId())
					require.Empty(t, restored.stores.calls)
					if setup.noCookies {
						require.Zero(t, restored.reads.reads, "the state cookie names no session to look up")
						require.Empty(t, restored.recorder.Header().Values("Set-Cookie"))
					}

					signedIn := newBrowserFixture(t, setup)
					created, err := signedIn.session.CreateSessionId(context.Background(), principalWithSubject(subject), nil)
					require.NoError(t, err)
					require.NotEqual(t, formerSessionId, created)
					require.Empty(t, signedIn.stores.calls)
					if setup.noCookies {
						require.Zero(t, signedIn.reads.reads, "a sign-in looks up no former session either")
					}
				})
			}
		}
	}
}
