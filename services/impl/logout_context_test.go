// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const (
	logoutTestClient   = "client-a"
	logoutTestRedirect = "https://client-a/signed-out"
)

// logoutContextFixture is an interaction service over the user session of a
// revocationFixture: alice's request carries the cookie of formerSessionId,
// whose record names client-a. The messages pass through the default message
// store and its JSON form; the clock is the fixture's.
type logoutContextFixture struct {
	*revocationFixture
	service       *InteractionService
	clients       mapClientStore
	checks        LogoutContextChecks
	logouts       storage.MessageStore[messages.LogoutMessage]
	notifications storage.MessageStore[contexts.LogoutNotificationContext]
	serviceLogs   *bytes.Buffer
}

func newLogoutContextFixture(t *testing.T, protected bool) *logoutContextFixture {
	t.Helper()
	sessions := newRevocationFixture(t, revocationSetup{noRevoker: true})
	sessions.authenticateAs(t, "alice")
	return newLogoutContextFixtureOn(sessions, protected)
}

func newLogoutContextFixtureOn(sessions *revocationFixture, protected bool) *logoutContextFixture {
	client := storage_models.NewClient()
	client.ClientId = logoutTestClient
	client.ClientName = "Client A"
	client.PostLogoutRedirectUris = []string{logoutTestRedirect}

	f := &logoutContextFixture{revocationFixture: sessions, clients: mapClientStore{logoutTestClient: client}, serviceLogs: &bytes.Buffer{}}
	provider := NewDataProtectionProvider()
	f.logouts = storage_impl.NewProtectedDataMessageStore[messages.LogoutMessage](provider, slog.New(slog.DiscardHandler))
	f.notifications = storage_impl.NewProtectedDataMessageStore[contexts.LogoutNotificationContext](provider, slog.New(slog.DiscardHandler))
	f.service = NewInteractionService(sessions.clock, f.logouts, nil, nil, sessions.session, nil, fixedServerUrls{base: "https://idp.example"}, f.notifications)
	f.checks = LogoutContextChecks{
		Clients:            f.clients,
		RedirectUris:       validators_impl.NewStrictRedirectUriValidator(),
		MessagesProtected:  protected,
		ServerSideSessions: true,
		Logger:             debugLogger(f.serviceLogs),
	}
	f.service.SetLogoutContextChecks(f.checks)
	return f
}

// ownMessage is the message of a sign-out alice's own browser asked for.
func (f *logoutContextFixture) ownMessage() *messages.LogoutMessage {
	return &messages.LogoutMessage{
		ClientId:              logoutTestClient,
		ClientName:            "name of the message",
		PostLogoutRedirectUri: logoutTestRedirect,
		SubjectId:             "alice",
		SessionId:             formerSessionId,
		ClientIds:             []string{logoutTestClient},
		Parameters: map[string][]string{
			"state":                             {"s 1"},
			"custom":                            {"kept"},
			messages.LogoutHintSessionParameter: {formerSessionId},
		},
	}
}

func (f *logoutContextFixture) write(t *testing.T, message *messages.LogoutMessage, created time.Time) string {
	t.Helper()
	handle, err := f.logouts.Write(context.Background(), messages.NewMessageWithCreated(message, created.Unix()))
	require.NoError(t, err)
	return handle
}

// notified returns the notification the sign-out iframe of request names, or
// nil without an iframe, and checks that request describes the same.
func (f *logoutContextFixture) notified(t *testing.T, request *messages.LogoutRequest) *contexts.LogoutNotificationContext {
	t.Helper()
	if request.SignOutIFrameUrl == "" {
		return nil
	}
	address, err := url.Parse(request.SignOutIFrameUrl)
	require.NoError(t, err)
	message, err := f.notifications.Read(context.Background(), address.Query().Get("endSessionId"))
	require.NoError(t, err)
	require.Equal(t, f.clock.Now().Unix(), message.Created)
	require.Equal(t, message.Data.SubjectId, request.SubjectId)
	require.Equal(t, message.Data.SessionId, request.SessionId)
	require.Equal(t, message.Data.ClientIds, request.ClientIds)
	return message.Data
}

func (f *logoutContextFixture) context(t *testing.T, handle string) *messages.LogoutRequest {
	t.Helper()
	request, err := f.service.GetLogoutContext(context.Background(), handle)
	require.NoError(t, err)
	require.NotNil(t, request)
	return request
}

// requireNoLogoutMessage asserts that request says nothing about a logout
// message.
func requireNoLogoutMessage(t *testing.T, request *messages.LogoutRequest) {
	t.Helper()
	require.True(t, request.ShowSignoutPrompt(), "the user is asked")
	require.Empty(t, request.ClientName)
	require.Empty(t, request.PostLogoutRedirectUri)
	require.Empty(t, request.UiLocales)
	require.Empty(t, request.Parameters)
}

// forEachProtection runs test with the messages protected and unprotected.
func forEachProtection(t *testing.T, test func(t *testing.T, protected bool)) {
	t.Helper()
	for _, protected := range []bool{true, false} {
		t.Run(fmt.Sprintf("protected=%t", protected), func(t *testing.T) {
			t.Parallel()
			test(t, protected)
		})
	}
}

func TestLogoutMessageExpires(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		age   time.Duration
		valid bool
	}{
		"just written":           {age: 0, valid: true},
		"14 minutes":             {age: 14 * time.Minute, valid: true},
		"15 minutes":             {age: 15 * time.Minute, valid: true},
		"15 minutes 1 second":    {age: 15*time.Minute + time.Second},
		"16 minutes":             {age: 16 * time.Minute},
		"59 seconds in advance":  {age: -59 * time.Second, valid: true},
		"1 minute in advance":    {age: -time.Minute},
		"61 seconds in advance":  {age: -61 * time.Second},
		"1 hour in advance":      {age: -time.Hour},
		"no time of its writing": {age: time.Duration(newSessionStateClock().Now().Unix()) * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachProtection(t, func(t *testing.T, protected bool) {
				f := newLogoutContextFixture(t, protected)
				handle := f.write(t, f.ownMessage(), f.clock.Now().Add(-tc.age))

				request := f.context(t, handle)

				require.NotNil(t, f.notified(t, request), "the session is notified in any case")
				if !tc.valid {
					requireNoLogoutMessage(t, request)
					return
				}
				require.Equal(t, protected, !request.ShowSignoutPrompt())
				require.Equal(t, logoutTestRedirect+"?state=s+1", request.PostLogoutRedirectUri)
			})
		})
	}
}

// The clock moves while the page waits for the user.
func TestLogoutMessageExpiresWhileThePageWaits(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		handle := f.write(t, f.ownMessage(), f.clock.Now())

		f.clock.now = f.clock.now.Add(15 * time.Minute)
		require.NotEmpty(t, f.context(t, handle).PostLogoutRedirectUri)
		f.clock.now = f.clock.now.Add(time.Second)
		requireNoLogoutMessage(t, f.context(t, handle))
	})
}

func TestInteractionServiceWithoutChecksAsks(t *testing.T) {
	t.Parallel()
	f := newLogoutContextFixture(t, true)
	service := NewInteractionService(f.clock, f.logouts, nil, nil, f.session, nil, fixedServerUrls{base: "https://idp.example"}, f.notifications)

	request, err := service.GetLogoutContext(context.Background(), f.write(t, f.ownMessage(), f.clock.Now()))

	require.NoError(t, err)
	require.True(t, request.ShowSignoutPrompt())
	require.Empty(t, request.ClientName)
	require.Empty(t, request.PostLogoutRedirectUri)
	require.Equal(t, []string{"client-a"}, f.notified(t, request).ClientIds, "the session is still notified")
}

func TestLogoutContextSurvivesClientStoreFailure(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		f.checks.Clients = &storeerrecho.ClientStore{Fail: storeerrecho.All}
		f.service.SetLogoutContextChecks(f.checks)

		request := f.context(t, f.write(t, f.ownMessage(), f.clock.Now()))

		require.True(t, request.ShowSignoutPrompt())
		require.Empty(t, request.ClientName)
		require.Empty(t, request.PostLogoutRedirectUri)
		require.NotNil(t, f.notified(t, request))
		logs := f.serviceLogs.String()
		require.Equal(t, 1, strings.Count(logs, "level=WARN"), logs)
		require.Contains(t, logs, "clientId="+logoutTestClient)
		require.Contains(t, logs, "errorType="+echoErrorType)
		require.Empty(t, storeerrecho.Leaks(logs, "alice", formerSessionId), logs)
	})
}

// invalidClientStore answers as the validating client store does for a client
// whose configuration is invalid.
type invalidClientStore struct{}

func (invalidClientStore) FindClientById(context.Context, string) (*storage_models.Client, error) {
	return nil, fmt.Errorf("%w: no grant type", storage.ErrInvalidClientConfiguration)
}

func TestDisabledClientIsNotConfirmed(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f *logoutContextFixture){
		"disabled":              func(f *logoutContextFixture) { f.clients[logoutTestClient].Enabled = false },
		"removed":               func(f *logoutContextFixture) { delete(f.clients, logoutTestClient) },
		"invalid configuration": func(f *logoutContextFixture) { f.checks.Clients = invalidClientStore{} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachProtection(t, func(t *testing.T, protected bool) {
				f := newLogoutContextFixture(t, protected)
				change(f)
				f.service.SetLogoutContextChecks(f.checks)

				request := f.context(t, f.write(t, f.ownMessage(), f.clock.Now()))

				require.True(t, request.ShowSignoutPrompt())
				require.Empty(t, request.ClientName)
				require.Empty(t, request.PostLogoutRedirectUri)
				require.Equal(t, []string{"kept"}, request.Parameters["custom"])
				require.NotNil(t, f.notified(t, request))
				require.NotContains(t, f.serviceLogs.String(), "level=WARN")
			})
		})
	}
}

// The name shown to the user is the registered one.
func TestLogoutContextTakesTheNameFromTheRegistration(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		request := f.context(t, f.write(t, f.ownMessage(), f.clock.Now()))
		require.Equal(t, "Client A", request.ClientName)
		require.Equal(t, []string{"kept"}, request.Parameters["custom"])
		require.NotContains(t, request.Parameters, "state")
		require.NotContains(t, request.Parameters, messages.LogoutHintSessionParameter)
	})
}

// A message without anything recorded of an id_token_hint is compared by its
// user and its session alone.
func TestLogoutMessageIsComparedWithoutAHint(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		withoutHint := func(f *logoutContextFixture) *messages.LogoutMessage {
			message := f.ownMessage()
			delete(message.Parameters, messages.LogoutHintSessionParameter)
			return message
		}
		t.Run("the same user and session", func(t *testing.T) {
			f := newLogoutContextFixture(t, protected)
			request := f.context(t, f.write(t, withoutHint(f), f.clock.Now()))
			require.Equal(t, protected, !request.ShowSignoutPrompt())
		})
		t.Run("another user", func(t *testing.T) {
			f := newLogoutContextFixture(t, protected)
			message := withoutHint(f)
			message.SubjectId = "bob"
			request := f.context(t, f.write(t, message, f.clock.Now()))
			requireNoLogoutMessage(t, request)
			require.Equal(t, "alice", f.notified(t, request).SubjectId)
		})
		t.Run("the request has lost its session", func(t *testing.T) {
			sessions := newRevocationFixture(t, revocationSetup{noRevoker: true, noCookie: true})
			sessions.authenticateAs(t, "alice")
			f := newLogoutContextFixtureOn(sessions, protected)
			request := f.context(t, f.write(t, withoutHint(f), f.clock.Now()))
			require.True(t, request.ShowSignoutPrompt())
			require.Equal(t, "Client A", request.ClientName)
			require.NotEmpty(t, request.PostLogoutRedirectUri)
			require.Empty(t, request.SignOutIFrameUrl)
		})
	})
}

// A message store may hand out the message it holds: reading it twice gives
// the same answer.
func TestLogoutContextLeavesTheMessageUnchanged(t *testing.T) {
	t.Parallel()
	f := newLogoutContextFixture(t, true)
	held := f.ownMessage()
	f.service.logout = fixedLogoutStore{message: held, created: f.clock.Now().Unix()}

	first := f.context(t, "handle")
	second := f.context(t, "handle")

	require.Equal(t, f.ownMessage(), held)
	require.False(t, second.ShowSignoutPrompt())
	require.Equal(t, first.PostLogoutRedirectUri, second.PostLogoutRedirectUri)
}

// While the session store cannot be read, the session cookie still tells
// which session the request belongs to.
func TestLogoutContextDuringSessionStoreFailure(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		t.Run("the message of this session", func(t *testing.T) {
			f := newLogoutContextFixture(t, protected)
			f.sessions.err = errSessionStoreReadOnly
			request := f.context(t, f.write(t, f.ownMessage(), f.clock.Now()))
			require.Equal(t, protected, !request.ShowSignoutPrompt())
			require.NotEmpty(t, request.PostLogoutRedirectUri)
			require.Equal(t, &contexts.LogoutNotificationContext{SubjectId: "alice", SessionId: formerSessionId, ClientIds: []string{"client-a"}}, f.notified(t, request))
		})
		t.Run("the message of another session", func(t *testing.T) {
			f := newLogoutContextFixture(t, protected)
			f.sessions.err = errSessionStoreReadOnly
			message := f.ownMessage()
			message.SessionId = "another-session"
			request := f.context(t, f.write(t, message, f.clock.Now()))
			requireNoLogoutMessage(t, request)
			require.Empty(t, request.SignOutIFrameUrl)
		})
		t.Run("a message naming no session", func(t *testing.T) {
			f := newLogoutContextFixture(t, protected)
			f.sessions.err = errSessionStoreReadOnly
			message := f.ownMessage()
			message.SessionId = ""
			request := f.context(t, f.write(t, message, f.clock.Now()))
			require.Empty(t, request.SignOutIFrameUrl)
		})
	})
}

// Signing out before reading the context leaves the session to the cookie of
// the request, and its clients to the message when the record cannot be read.
func TestLogoutContextAfterSignOutUsesOwnSnapshot(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		for name, tc := range map[string]struct {
			sessionId string
			notified  bool
		}{
			"the message of the ended session": {sessionId: formerSessionId, notified: true},
			"the message of another session":   {sessionId: "another-session"},
		} {
			t.Run(name, func(t *testing.T) {
				f := newLogoutContextFixture(t, protected)
				message := f.ownMessage()
				message.SessionId = tc.sessionId
				message.ClientIds = []string{"client-of-the-message"}
				handle := f.write(t, message, f.clock.Now())
				require.NoError(t, f.session.RemoveSessionIdCookie())
				f.sessions.err = errSessionStoreReadOnly

				request := f.context(t, handle)

				if !tc.notified {
					requireNoLogoutMessage(t, request)
					require.Empty(t, request.SignOutIFrameUrl)
					return
				}
				require.Equal(t, []string{"client-of-the-message"}, f.notified(t, request).ClientIds)
			})
		}
	})
}

// failingClientList is a user session whose client list cannot be read.
type failingClientList struct{ *UserSession }

func (failingClientList) GetClientList() ([]string, error) {
	return nil, &storeerrecho.Error{Method: "GetClientList", Args: []string{formerSessionId}}
}

func TestLogoutContextFailsWithoutTheClientList(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		f.service.user = failingClientList{f.session}

		request, err := f.service.GetLogoutContext(context.Background(), f.write(t, f.ownMessage(), f.clock.Now()))

		requireStoreErrRedacted(t, err, "read session clients: "+echoErrorType, "")
		require.NotNil(t, request)
		requireNoLogoutMessage(t, request)
		require.Empty(t, request.SignOutIFrameUrl)
	})
}

func TestLogoutContextReportsBothFailures(t *testing.T) {
	t.Parallel()
	f := newLogoutContextFixture(t, true)
	f.service.logout = &storeerrecho.MessageStore[messages.LogoutMessage]{Fail: storeerrecho.All}
	f.service.notifications = &storeerrecho.MessageStore[contexts.LogoutNotificationContext]{Fail: storeerrecho.All}

	request, err := f.service.GetLogoutContext(context.Background(), "unreadable-handle")

	require.Nil(t, request, "the notifications are lost")
	require.ErrorIs(t, err, storeerrecho.ErrEcho)
	require.Contains(t, err.Error(), "read logout message: "+echoErrorType)
	require.Contains(t, err.Error(), "write end-session notification: "+echoErrorType)
	require.Empty(t, storeerrecho.Leaks(err.Error(), "unreadable-handle", formerSessionId, "alice"))
}

func TestLogoutContextUnreadableHandleNotifiesTheSession(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		f.service.logout = &storeerrecho.MessageStore[messages.LogoutMessage]{Fail: storeerrecho.All}

		request, err := f.service.GetLogoutContext(context.Background(), "unreadable-handle")

		requireStoreErrRedacted(t, err, "read logout message: "+echoErrorType, "", "unreadable-handle")
		requireNoLogoutMessage(t, request)
		require.Equal(t, []string{"client-a"}, f.notified(t, request).ClientIds)
	})
}

// Nobody signed in: the session of the message is all there is.
func TestLogoutContextWithoutUserUsesTheSnapshot(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		f.session.handlerProvider = nil
		message := f.ownMessage()

		request := f.context(t, f.write(t, message, f.clock.Now()))
		require.True(t, request.ShowSignoutPrompt())
		require.Equal(t, "Client A", request.ClientName)
		require.NotEmpty(t, request.PostLogoutRedirectUri)
		require.Equal(t, formerSessionId, f.notified(t, request).SessionId)
		require.NotContains(t, f.serviceLogs.String(), "level=INFO")

		message.SessionId, message.ClientIds = "", nil
		request = f.context(t, f.write(t, message, f.clock.Now()))
		require.Empty(t, request.SignOutIFrameUrl)
		require.Empty(t, request.SubjectId)
		logs := f.serviceLogs.String()
		require.Equal(t, 1, strings.Count(logs, "level=INFO"), logs)
		require.Contains(t, logs, "clientId="+logoutTestClient)
		require.Empty(t, storeerrecho.Leaks(logs, "alice", formerSessionId), logs)

		f.serviceLogs.Reset()
		f.checks.ServerSideSessions = false
		f.service.SetLogoutContextChecks(f.checks)
		f.context(t, f.write(t, message, f.clock.Now()))
		f.context(t, "")
		require.Empty(t, f.serviceLogs.String())
	})
}

// A principal that is not authenticated is nobody, even when it names a
// subject.
func TestLogoutContextIgnoresAnUnauthenticatedPrincipal(t *testing.T) {
	t.Parallel()
	f := newLogoutContextFixture(t, true)
	handle := f.write(t, f.ownMessage(), f.clock.Now())
	require.False(t, f.context(t, handle).ShowSignoutPrompt(), "the authenticated user is not asked")

	f = newLogoutContextFixture(t, true)
	f.session.user = claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("alice"))}),
	)))
	request := f.context(t, f.write(t, f.ownMessage(), f.clock.Now()))
	require.True(t, request.ShowSignoutPrompt())
	require.Equal(t, "Client A", request.ClientName)
	require.NotEmpty(t, request.PostLogoutRedirectUri)
}

// The own session identifier methods.
func TestUserSessionNamesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		setup revocationSetup
		want  string
	}{
		"plain cookie":             {setup: revocationSetup{noRevoker: true}, want: formerSessionId},
		"protected cookie":         {want: formerSessionId},
		"no cookie":                {setup: revocationSetup{noCookie: true}},
		"unreadable cookie":        {setup: revocationSetup{cookie: formerSessionId}},
		"sessions are off":         {setup: revocationSetup{noRevoker: true, sessionsDisabled: true}},
		"the store cannot be read": {setup: revocationSetup{noRevoker: true, readErr: errSessionStoreReadOnly}, want: formerSessionId},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRevocationFixture(t, tc.setup)
			f.authenticateAs(t, "alice")

			require.Equal(t, tc.want, f.session.RequestSessionId())
			require.NoError(t, f.session.RemoveSessionIdCookie())
			f.recorder.Header().Del("Set-Cookie")
			require.Equal(t, tc.want, f.session.RequestSessionId(), "also after the sign-out")

			require.Zero(t, f.sessions.reads)
			require.Empty(t, f.recorder.Header().Values("Set-Cookie"))
		})
	}
	require.Empty(t, NewUserSession(nil, nil, nil, nil, nil, nil, nil, nil).RequestSessionId())
}

func TestUserSessionReadsTheSessionItEnded(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		setup   revocationSetup
		subject string
		before  func(t *testing.T, f *revocationFixture)
		found   bool
		reads   int
	}{
		"ended":                       {subject: "alice", found: true, reads: 1},
		"ended with protected cookie": {subject: "alice", found: true, reads: 1},
		"not ended": {subject: "alice", before: func(t *testing.T, f *revocationFixture) {
			f.session.removed = false
		}},
		"another subject": {subject: "bob", reads: 1},
		"nobody":          {},
		"no cookie":       {setup: revocationSetup{noCookie: true}, subject: "alice"},
		"no record":       {setup: revocationSetup{noRecord: true}, subject: "alice", reads: 1},
		"expired": {subject: "alice", reads: 1, before: func(t *testing.T, f *revocationFixture) {
			f.expireFormerSession(t)
		}},
		"sessions are off": {setup: revocationSetup{sessionsDisabled: true}, subject: "alice"},
		"signed in again": {subject: "alice", reads: 0, before: func(t *testing.T, f *revocationFixture) {
			f.session.session = "a-new-session"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.setup.noRevoker = name != "ended with protected cookie"
			f := newRevocationFixture(t, tc.setup)
			if tc.subject != "" {
				f.authenticateAs(t, tc.subject)
			}
			require.NoError(t, f.session.RemoveSessionIdCookie())
			if tc.before != nil {
				tc.before(t, f)
			}
			f.recorder.Header().Del("Set-Cookie")

			record := f.session.EndedSession(context.Background())

			if tc.found {
				require.NotNil(t, record)
				require.Equal(t, formerSessionId, record.SessionID)
				require.Equal(t, []string{"client-a"}, record.ClientIDs)
				require.Empty(t, f.session.GetSessionId(), "the session is not restored")
			} else {
				require.Nil(t, record)
			}
			require.Equal(t, tc.reads, f.sessions.reads)
			require.Empty(t, f.recorder.Header().Values("Set-Cookie"), "no cookie is written")
			require.Empty(t, f.logs.String())
		})
	}
}

// A context read after the sign-out reads the ended session once.
func TestLogoutContextReadsTheEndedSessionOnce(t *testing.T) {
	t.Parallel()
	forEachProtection(t, func(t *testing.T, protected bool) {
		f := newLogoutContextFixture(t, protected)
		require.NoError(t, f.session.RemoveSessionIdCookie())
		require.Equal(t, []string{"client-a"}, f.notified(t, f.context(t, "")).ClientIds)
		require.Equal(t, 1, f.sessions.reads)
	})
}

// The types are part of the JSON form, not of the store.
func TestMessageStoreKeepsTheTypesApart(t *testing.T) {
	t.Parallel()
	provider := NewDataProtectionProvider()
	logger := slog.New(slog.DiscardHandler)
	logouts := storage_impl.NewProtectedDataMessageStore[messages.LogoutMessage](provider, logger)
	failures := storage_impl.NewProtectedDataMessageStore[messages.ErrorMessage](provider, logger)
	notifications := storage_impl.NewProtectedDataMessageStore[contexts.LogoutNotificationContext](provider, logger)
	ctx := context.Background()

	logout := &messages.LogoutMessage{ClientId: "c", SubjectId: "s", SessionId: "sid", ClientIds: []string{"c"}, Parameters: map[string][]string{"p": {"v"}}}
	failure := &messages.ErrorMessage{ClientId: "c", Error: "invalid_request", RequestId: "r"}
	notification := &contexts.LogoutNotificationContext{SubjectId: "s", SessionId: "sid", Issuer: "i", ClientIds: []string{"c"}}
	handles := map[string]string{}
	var err error
	handles["logout"], err = logouts.Write(ctx, messages.NewMessageWithCreated(logout, 7))
	require.NoError(t, err)
	handles["error"], err = failures.Write(ctx, messages.NewMessageWithCreated(failure, 7))
	require.NoError(t, err)
	handles["logout_notification"], err = notifications.Write(ctx, messages.NewMessageWithCreated(notification, 7))
	require.NoError(t, err)

	for kind, handle := range handles {
		protected, err := base64.URLEncoding.DecodeString(handle)
		require.NoError(t, err)
		plain, err := base64.RawURLEncoding.DecodeString(string(protected))
		require.NoError(t, err)
		var form struct{ Data map[string]any }
		require.NoError(t, json.Unmarshal(plain, &form))
		require.Equal(t, kind, form.Data["MessageType"])

		readLogout, err := logouts.Read(ctx, handle)
		require.NoError(t, err)
		readFailure, err := failures.Read(ctx, handle)
		require.NoError(t, err)
		readNotification, err := notifications.Read(ctx, handle)
		require.NoError(t, err)
		wantLogout, wantFailure, wantNotification := &messages.LogoutMessage{}, &messages.ErrorMessage{}, &contexts.LogoutNotificationContext{}
		switch kind {
		case "logout":
			wantLogout = logout
		case "error":
			wantFailure = failure
		default:
			wantNotification = notification
		}
		require.Equal(t, wantLogout, readLogout.Data, kind)
		require.Equal(t, wantFailure, readFailure.Data, kind)
		require.Equal(t, wantNotification, readNotification.Data, kind)
		require.EqualValues(t, 7, readLogout.Created)
	}

	var reused messages.LogoutMessage
	reused.ClientId = "left over"
	require.NoError(t, json.Unmarshal([]byte(`{"ClientId":"c"}`), &reused))
	require.Equal(t, messages.LogoutMessage{}, reused, "a message without a type is empty")
	require.Error(t, json.Unmarshal([]byte(`{"MessageType":"logout","ClientId":1}`), &reused))
	require.NoError(t, json.Unmarshal([]byte(`{"MessageType":1,"ClientId":"c"}`), &reused))
	require.Equal(t, messages.LogoutMessage{}, reused)
}
