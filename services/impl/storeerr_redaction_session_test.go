// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// The exported entries of the session, device flow and grant revocation
// services redact the errors of the storage ports they call (DW-611, DW-613,
// DW-614): a store failing with an error that echoes every argument it was
// given reaches neither the returned error nor the log, which name only the
// operation and the Go type of the store's error, and the returned error
// still unwraps to the store's error.

// echoErrorType is the Go type of every echo store error, as the redacted
// texts name it.
const echoErrorType = "*storeerrecho.Error"

// storeErrRedactionSessionId is a session id long enough to tell its logged
// prefix from the whole id.
const storeErrRedactionSessionId = "session-echo-0123456789abcdef"

// requireStoreErrRedacted asserts that err, when want is not empty, reads
// want and unwraps to the echo store's error, and that neither err nor logs
// carries the echo marker or any of secrets.
func requireStoreErrRedacted(t *testing.T, err error, want, logs string, secrets ...string) {
	t.Helper()
	if want == "" {
		require.NoError(t, err)
	} else {
		require.EqualError(t, err, want)
		require.ErrorIs(t, err, storeerrecho.ErrEcho, "errors.Is reaches the store's error")
		var echoed *storeerrecho.Error
		require.ErrorAs(t, err, &echoed, "errors.As reaches the store's error")
		require.Empty(t, storeerrecho.Leaks(err.Error(), append(secrets, echoed.Args...)...), "the error carries no store error text")
	}
	require.Empty(t, storeerrecho.Leaks(logs, secrets...), "the log carries no store error text: %s", logs)
	require.NotContains(t, logs, "error=", "the log carries no error text: %s", logs)
}

func TestStoreErrRedactionSessionUserSession(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// run arranges the failure, calls the entry and returns its error,
		// the captured log and the session id the store was given.
		run  func(t *testing.T) (error, string, string)
		want string
		// warning is logged with the type of the store's error.
		warning string
	}{
		"EnsureSessionIdCookie load": {
			run: func(t *testing.T) (error, string, string) {
				f := newRestoreFixture(t, true)
				f.session.user = principalWithSubject("alice")
				f.session.store = &storeerrecho.SessionStore{Inner: f.store, Fail: storeerrecho.Only("GetSession")}
				return f.session.EnsureSessionIdCookie(context.Background()), f.logs.String(), "seed-session"
			},
			want: "load session: " + echoErrorType,
		},
		"EnsureSessionIdCookie renew expired session": {
			run: func(t *testing.T) (error, string, string) {
				f := newRevocationFixture(t, revocationSetup{})
				f.expireFormerSession(t)
				f.sessions.Store = &storeerrecho.SessionStore{Inner: f.sessions.Store, Fail: storeerrecho.Only("RenewSession")}
				f.session.user = principalWithSubject("alice")
				return f.session.EnsureSessionIdCookie(context.Background()), f.logs.String(), formerSessionId
			},
			want:    "restore session: renew expired session: " + echoErrorType,
			warning: "restore session: cannot renew the expired session",
		},
		"GetSessionId restore": {
			run: func(t *testing.T) (error, string, string) {
				f := newRestoreFixture(t, true)
				f.session.user = principalWithSubject("alice")
				f.session.store = &storeerrecho.SessionStore{Inner: f.store, Fail: storeerrecho.Only("GetSession")}
				require.Empty(t, f.session.GetSessionId())
				return nil, f.logs.String(), "seed-session"
			},
			warning: "restore session: cannot load session",
		},
		"GetClientList restore renew expired session": {
			run: func(t *testing.T) (error, string, string) {
				f := newRevocationFixture(t, revocationSetup{})
				f.expireFormerSession(t)
				f.sessions.Store = &storeerrecho.SessionStore{Inner: f.sessions.Store, Fail: storeerrecho.Only("RenewSession")}
				f.session.user = principalWithSubject("alice")
				clients, err := f.session.GetClientList()
				require.NoError(t, err)
				require.Empty(t, clients)
				return nil, f.logs.String(), formerSessionId
			},
			warning: "restore session: cannot renew the expired session",
		},
		"AddClientId": {
			run: func(t *testing.T) (error, string, string) {
				f := newRestoreFixture(t, true)
				f.session.user = principalWithSubject("alice")
				f.session.store = &storeerrecho.SessionStore{Inner: f.store, Fail: storeerrecho.Only("AddClientID")}
				return f.session.AddClientId(context.Background(), "client-b"), f.logs.String(), "seed-session"
			},
			warning: "failed to persist client id to session store",
		},
		"EndedSession": {
			run: func(t *testing.T) (error, string, string) {
				f := newRestoreFixture(t, true)
				f.session.user = principalWithSubject("alice")
				f.session.store = &storeerrecho.SessionStore{Inner: f.store, Fail: storeerrecho.Only("GetSession")}
				require.NoError(t, f.session.RemoveSessionIdCookie())
				require.Nil(t, f.session.EndedSession(context.Background()))
				return nil, f.logs.String(), "seed-session"
			},
			warning: "logout context: cannot load the ended session",
		},
		"CreateSessionId create": {
			run: func(t *testing.T) (error, string, string) {
				f := newRestoreFixture(t, true)
				f.session.store = &storeerrecho.SessionStore{Inner: f.store, Fail: storeerrecho.Only("CreateSession")}
				created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("bob"), nil)
				require.Empty(t, created)
				return err, f.logs.String(), "seed-session"
			},
			want: "create session: " + echoErrorType,
		},
		"CreateSessionId load the former session": {
			run: func(t *testing.T) (error, string, string) {
				f := newRevocationFixture(t, revocationSetup{})
				f.sessions.Store = &storeerrecho.SessionStore{Inner: f.sessions.Store, Fail: storeerrecho.Only("GetSession")}
				created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
				require.NotEmpty(t, created, "a new session is created")
				return err, f.logs.String(), formerSessionId
			},
			warning: "create session: cannot load the former session",
		},
		"CreateSessionId renew": {
			run: func(t *testing.T) (error, string, string) {
				f := newRevocationFixture(t, revocationSetup{})
				f.sessions.Store = &storeerrecho.SessionStore{Inner: f.sessions.Store, Fail: storeerrecho.Only("RenewSession")}
				created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
				require.Empty(t, created)
				return err, f.logs.String(), formerSessionId
			},
			want: "create session: renew session: " + echoErrorType,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err, logs, sessionId := tc.run(t)

			requireStoreErrRedacted(t, err, tc.want, logs, sessionId)
			if tc.warning != "" {
				require.Contains(t, logs, tc.warning)
				require.Contains(t, logs, "errorType="+echoErrorType)
			}
		})
	}
}

// storeErrRedactionUserCode is the user code of the pending device
// authorization the device flow tests seed.
const storeErrRedactionUserCode = "ECHO-USER-CODE-4711"

// newStoreErrRedactionDeviceFlow returns an interaction service over the
// default device flow code service, whose device flow store is an echo store
// failing fail over a memory store holding a pending authorization under
// storeErrRedactionUserCode, and a session store holding
// storeErrRedactionSessionId of alice behind an echo store failing
// sessionFail.
func newStoreErrRedactionDeviceFlow(t *testing.T, fail, sessionFail storeerrecho.Failing) (*DeviceFlowInteractionService, *bytes.Buffer) {
	t.Helper()
	inner := memory.NewMemoryDeviceFlowStore()
	require.NoError(t, inner.StoreDeviceAuthorization(context.Background(), "echo-device-code", storeErrRedactionUserCode, pendingRecord()))
	codes := NewDeviceFlowCodeService(&storeerrecho.DeviceFlowStore{Inner: inner, Fail: fail}, NewHandleGenerationService())

	clock := fixedInteractionClock{now: interactionNow}
	sessions := sessionpkg.NewMemoryStore(clock)
	require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
		SessionID: storeErrRedactionSessionId,
		SubjectID: "alice",
		Created:   interactionNow.Add(-time.Hour),
		Expires:   interactionNow.Add(time.Hour),
	}))

	f := newInteractionFixture()
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewDeviceFlowInteractionService(codes, f.clients, &storeerrecho.SessionStore{Inner: sessions, Fail: sessionFail}, clock, logger), logs
}

// DW-613: a device flow store failure reaches Approve's caller as the
// operation and the type of the store's error only.
func TestStoreErrRedactionSessionDeviceFlowApprove(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail, sessionFail storeerrecho.Failing
		want              string
	}{
		"find by user code": {
			fail: storeerrecho.Only("FindByUserCode"),
			want: "find device authorization: find device authorization by user code: " + echoErrorType,
		},
		"update by user code": {
			fail: storeerrecho.Only("UpdateByUserCode"),
			want: "approve device authorization: update device authorization by user code: " + echoErrorType,
		},
		"get session": {
			sessionFail: storeerrecho.Only("GetSession"),
			want:        "approve device authorization: get session: " + echoErrorType,
		},
		"record client in session": {
			sessionFail: storeerrecho.Only("AddClientID"),
			want:        "approve device authorization: record client in session: " + echoErrorType,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service, logs := newStoreErrRedactionDeviceFlow(t, tc.fail, tc.sessionFail)

			err := service.Approve(context.Background(), storeErrRedactionUserCode, subjectPrincipal("alice"), storeErrRedactionSessionId, []string{"openid"})

			requireStoreErrRedacted(t, err, tc.want, logs.String(), storeErrRedactionUserCode, storeErrRedactionSessionId, "echo-device-code")
		})
	}
}

// The default device flow code service wraps the store's sentinels, which
// errors.Is still finds: Approve and Deny still tell a concurrent decision
// and an unknown user code from a store failure.
func TestStoreErrRedactionSessionDeviceFlowSentinels(t *testing.T) {
	t.Parallel()
	service, _ := newStoreErrRedactionDeviceFlow(t, nil, nil)
	codes := service.codes

	_, err := codes.FindByUserCode(context.Background(), "unknown-user-code")
	require.EqualError(t, err, "find device authorization by user code: *errors.errorString")
	require.ErrorIs(t, err, storage.ErrNotFound)
	require.ErrorIs(t, service.Approve(context.Background(), "unknown-user-code", subjectPrincipal("alice"), "", []string{"openid"}), services.ErrDeviceFlowUserCodeNotFound)

	err = codes.UpdateByUserCode(context.Background(), storeErrRedactionUserCode, pendingRecord(), 7)
	require.ErrorIs(t, err, storage.ErrVersionConflict)
}

func TestStoreErrRedactionSessionDeviceFlowCodeService(t *testing.T) {
	t.Parallel()
	const deviceCode = "echo-device-code"
	for name, tc := range map[string]struct {
		call func(*DeviceFlowCodeService) error
		want string
	}{
		"StoreDeviceAuthorization": {
			call: func(s *DeviceFlowCodeService) error {
				_, err := s.StoreDeviceAuthorization(context.Background(), storeErrRedactionUserCode, pendingRecord())
				return err
			},
			want: "store device authorization: " + echoErrorType,
		},
		"FindByUserCode": {
			call: func(s *DeviceFlowCodeService) error {
				_, err := s.FindByUserCode(context.Background(), storeErrRedactionUserCode)
				return err
			},
			want: "find device authorization by user code: " + echoErrorType,
		},
		"FindByDeviceCode": {
			call: func(s *DeviceFlowCodeService) error {
				_, err := s.FindByDeviceCode(context.Background(), deviceCode)
				return err
			},
			want: "find device authorization by device code: " + echoErrorType,
		},
		"UpdateByUserCode": {
			call: func(s *DeviceFlowCodeService) error {
				return s.UpdateByUserCode(context.Background(), storeErrRedactionUserCode, pendingRecord(), 1)
			},
			want: "update device authorization by user code: " + echoErrorType,
		},
		"TakeByDeviceCode": {
			call: func(s *DeviceFlowCodeService) error {
				_, err := s.TakeByDeviceCode(context.Background(), deviceCode)
				return err
			},
			want: "take device authorization by device code: " + echoErrorType,
		},
		"RemoveByDeviceCode": {
			call: func(s *DeviceFlowCodeService) error {
				return s.RemoveByDeviceCode(context.Background(), deviceCode)
			},
			want: "remove device authorization by device code: " + echoErrorType,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := &storeerrecho.DeviceFlowStore{Fail: storeerrecho.All}
			service := NewDeviceFlowCodeService(store, NewHandleGenerationService())

			err := tc.call(service)

			require.Equal(t, []string{name}, store.Failed())
			requireStoreErrRedacted(t, err, tc.want, "", storeErrRedactionUserCode, deviceCode)
		})
	}
}

// DW-611: a failed removal of a session's online refresh tokens is returned
// as the operation and the type of the store's error, and logged with the
// session id prefix and the error type only, with and without a logger.
func TestStoreErrRedactionSessionRevokeOnlineRefreshTokens(t *testing.T) {
	t.Parallel()
	const want = "remove online refresh tokens: " + echoErrorType
	for _, withLogger := range []bool{false, true} {
		for name, revoke := range map[string]func(refresh storage.RefreshTokenStore, logger *slog.Logger) error{
			"SessionGrantRevoker": func(refresh storage.RefreshTokenStore, logger *slog.Logger) error {
				return NewSessionGrantRevoker(nil, nil, refresh, nil, nil, logger).RevokeOnlineRefreshTokens(context.Background(), storeErrRedactionSessionId)
			},
			"LogoutRefreshTokenRevoker": func(refresh storage.RefreshTokenStore, logger *slog.Logger) error {
				clock := fixedClock{}
				sessions := sessionpkg.NewMemoryStore(clock)
				require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
					SessionID: storeErrRedactionSessionId, SubjectID: "bob", Created: clock.Now(), Renewed: clock.Now(),
					Expires: clock.Now().Add(time.Hour), ClientIDs: []string{"rp"},
				}))
				return NewLogoutRefreshTokenRevoker(refresh, sessions, clock, logger).RevokeOnlineRefreshTokens(context.Background(),
					&contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: storeErrRedactionSessionId, ClientIds: []string{"rp"}})
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				refresh := &storeerrecho.RefreshTokenStore{Fail: storeerrecho.Only("RemoveOnlineRefreshTokensBySession")}
				logs := &bytes.Buffer{}
				var logger *slog.Logger
				if withLogger {
					logger = debugLogger(logs)
				}

				err := revoke(refresh, logger)

				require.Equal(t, []string{"RemoveOnlineRefreshTokensBySession"}, refresh.Failed())
				requireStoreErrRedacted(t, err, want, logs.String(), storeErrRedactionSessionId)
				if withLogger {
					require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
					require.Contains(t, logs.String(), "errorType="+echoErrorType)
					require.Contains(t, logs.String(), "sessionIdPrefix="+sessionIdPrefix(storeErrRedactionSessionId))
				}
			})
		}
	}
}

// LogoutRefreshTokenRevoker, the back-channel and the front-channel logout
// check the logout context against the session store; a failed read is
// logged with the error type only and revokes or notifies nothing.
func TestStoreErrRedactionSessionLogoutContextCheck(t *testing.T) {
	t.Parallel()
	logout := func() *contexts.LogoutNotificationContext {
		return &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: storeErrRedactionSessionId, ClientIds: []string{"rp"}}
	}
	for name, tc := range map[string]struct {
		run     func(sessions sessionpkg.Store, logger *slog.Logger) error
		warning string
	}{
		"LogoutRefreshTokenRevoker.RevokeOnlineRefreshTokens": {
			run: func(sessions sessionpkg.Store, logger *slog.Logger) error {
				refresh := &storeerrecho.RefreshTokenStore{}
				err := NewLogoutRefreshTokenRevoker(refresh, sessions, fixedClock{}, logger).RevokeOnlineRefreshTokens(context.Background(), logout())
				require.False(t, refresh.Called("RemoveOnlineRefreshTokensBySession"), "nothing is revoked")
				return err
			},
			warning: "end-session refresh token revocation: skipped, cannot read the session",
		},
		"BackchannelLogoutService.SendLogoutNotificationsAsync": {
			run: func(sessions sessionpkg.Store, logger *slog.Logger) error {
				f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: "https://rp.wicket.test/bc", SessionId: storeErrRedactionSessionId})
				f.service.sessions = sessions
				f.service.logger = logger
				err := f.service.SendLogoutNotificationsAsync(logout())
				require.Zero(t, f.notifications.calls, "nothing is notified")
				return err
			},
			warning: "back-channel logout: skipped, cannot read the session",
		},
		"LogoutNotificationService.GetFrontChannelLogoutNotificationsUrls": {
			run: func(sessions sessionpkg.Store, logger *slog.Logger) error {
				options := deliveringOptions()
				urls, err := NewLogoutNotificationService(mapClientStore{"rp": frontChannelClient("rp")}, staticIssuerName("https://wicket.test"),
					sessions, fixedClock{}, options, logger).GetFrontChannelLogoutNotificationsUrls(context.Background(), logout())
				require.Empty(t, urls, "nothing is notified")
				return err
			},
			warning: "front-channel logout: skipped, cannot read the session",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sessions := &storeerrecho.SessionStore{Fail: storeerrecho.Only("GetSession")}
			logs := &bytes.Buffer{}

			err := tc.run(sessions, debugLogger(logs))

			require.Equal(t, []string{"GetSession"}, sessions.Failed())
			requireStoreErrRedacted(t, err, "", logs.String(), storeErrRedactionSessionId)
			require.Contains(t, logs.String(), tc.warning)
			require.Contains(t, logs.String(), "errorType="+echoErrorType)
		})
	}
}

// SessionGrantRevoker.Revoke keeps its "<store>: <type>" lines joined by
// newlines (DW-609, DW-610); ClientGrantRevoker.Revoke reads the same.
func TestStoreErrRedactionSessionGrantRevokers(t *testing.T) {
	t.Parallel()
	const clientId = "echo-client"
	for _, withLogger := range []bool{false, true} {
		for name, tc := range map[string]struct {
			revoke func(logger *slog.Logger) error
			stores []string
			// secret is the handle the stores were given.
			secret string
		}{
			"SessionGrantRevoker.Revoke": {
				revoke: func(logger *slog.Logger) error {
					return NewSessionGrantRevoker(
						&storeerrecho.AuthorizationCodeStore{Fail: storeerrecho.All},
						&storeerrecho.DeviceFlowStore{Fail: storeerrecho.All},
						&storeerrecho.RefreshTokenStore{Fail: storeerrecho.All},
						&storeerrecho.ReferenceTokenStore{Fail: storeerrecho.All},
						&storeerrecho.PersistedGrantStore{Fail: storeerrecho.All},
						logger,
					).Revoke(context.Background(), storeErrRedactionSessionId, "alice")
				},
				stores: []string{"authorization codes", "device codes", "refresh tokens", "reference tokens", "persisted grants"},
				secret: storeErrRedactionSessionId,
			},
			"ClientGrantRevoker.Revoke": {
				revoke: func(logger *slog.Logger) error {
					return NewClientGrantRevoker(
						&storeerrecho.AuthorizationCodeStore{Fail: storeerrecho.All},
						&storeerrecho.RefreshTokenStore{Fail: storeerrecho.All},
						&storeerrecho.ReferenceTokenStore{Fail: storeerrecho.All},
						&storeerrecho.UserConsentStore{Fail: storeerrecho.All},
						&storeerrecho.PersistedGrantStore{Fail: storeerrecho.All},
						logger,
					).Revoke(context.Background(), clientId)
				},
				stores: []string{"authorization codes", "refresh tokens", "reference tokens", "user consents", "persisted grants"},
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				logs := &bytes.Buffer{}
				var logger *slog.Logger
				if withLogger {
					logger = debugLogger(logs)
				}

				err := tc.revoke(logger)

				lines := make([]string, 0, len(tc.stores))
				failures := make([]string, 0, len(tc.stores))
				for _, store := range tc.stores {
					lines = append(lines, store+": "+echoErrorType)
					failures = append(failures, store+" ("+echoErrorType+")")
				}
				requireStoreErrRedacted(t, err, strings.Join(lines, "\n"), logs.String(), tc.secret)
				require.NotContains(t, err.Error(), clientId)
				var joined interface{ Unwrap() []error }
				require.True(t, errors.As(err, &joined))
				for _, each := range joined.Unwrap() {
					require.ErrorIs(t, each, storeerrecho.ErrEcho, "each store's error unwraps")
				}
				if withLogger {
					require.Contains(t, logs.String(), strings.Join(failures, ", "))
				}
			})
		}
	}
}

// hostEchoingDeviceFlowCodes is a host DeviceFlowCodeService whose failing
// methods return their own error repeating the user code: it embeds the
// default service for every other call.
type hostEchoingDeviceFlowCodes struct {
	services.DeviceFlowCodeService
	failFind, failUpdate bool
}

type hostEchoingError struct{ userCode string }

func (e *hostEchoingError) Error() string {
	return storeerrecho.Marker + " host device flow store failed for " + e.userCode
}

func (c *hostEchoingDeviceFlowCodes) FindByUserCode(ctx context.Context, userCode string) (*storage_models.DeviceCode, error) {
	if c.failFind {
		return nil, &hostEchoingError{userCode: userCode}
	}
	return c.DeviceFlowCodeService.FindByUserCode(ctx, userCode)
}

func (c *hostEchoingDeviceFlowCodes) UpdateByUserCode(ctx context.Context, userCode string, data *storage_models.DeviceCode, expectedVersion int) error {
	if c.failUpdate {
		return &hostEchoingError{userCode: userCode}
	}
	return c.DeviceFlowCodeService.UpdateByUserCode(ctx, userCode, data, expectedVersion)
}

// DW-613: a host-supplied DeviceFlowCodeService whose error repeats the
// user code reaches the callers of Approve and Deny as the operation and the
// type of its error only.
func TestStoreErrRedactionSessionHostDeviceFlowCodeService(t *testing.T) {
	t.Parallel()
	const errType = "*impl.hostEchoingError"
	for name, tc := range map[string]struct {
		failFind, failUpdate bool
		deny                 bool
		want                 string
	}{
		"approve, find":   {failFind: true, want: "find device authorization: " + errType},
		"approve, update": {failUpdate: true, want: "approve device authorization: " + errType},
		"deny, update":    {failUpdate: true, deny: true, want: "deny device authorization: " + errType},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service, logs := newStoreErrRedactionDeviceFlow(t, nil, nil)
			service.codes = &hostEchoingDeviceFlowCodes{DeviceFlowCodeService: service.codes, failFind: tc.failFind, failUpdate: tc.failUpdate}

			var err error
			if tc.deny {
				err = service.Deny(context.Background(), storeErrRedactionUserCode)
			} else {
				err = service.Approve(context.Background(), storeErrRedactionUserCode, subjectPrincipal("alice"), storeErrRedactionSessionId, []string{"openid"})
			}

			require.EqualError(t, err, tc.want)
			var hostErr *hostEchoingError
			require.ErrorAs(t, err, &hostErr)
			require.Empty(t, storeerrecho.Leaks(err.Error()+logs.String(), storeErrRedactionUserCode, storeErrRedactionSessionId))
		})
	}
}
