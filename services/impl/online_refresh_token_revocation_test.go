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

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models/contexts"
	responses_models "github.com/gonewx/wicket/responses/models"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
)

// onlineRemovalStore records the removals of online refresh tokens by
// session and fails them when err is set.
type onlineRemovalStore struct {
	storage.RefreshTokenStore
	calls []string
	err   error
	// cancelled records whether a call saw a cancelled context.
	cancelled bool
}

func (s *onlineRemovalStore) RemoveOnlineRefreshTokensBySession(ctx context.Context, sessionId string) (int, error) {
	if ctx.Err() != nil {
		s.cancelled = true
	}
	s.calls = append(s.calls, sessionId)
	if s.err != nil {
		return 0, s.err
	}
	return 2, nil
}

func debugLogger(logs *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestRefreshTokenOnlineSessionBinding(t *testing.T) {
	t.Parallel()
	sessionAccessToken := &models.Token{Claims: []*claims.Claim{
		claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSessionId), claims.WithClaimValue("session-1")),
	}}
	online := []string{"openid", "profile"}
	extended := []string{"openid", "offline_access_extended"}
	offline := []string{"openid", "offline_access"}
	cases := map[string]struct {
		bound, online bool
		scopes        []string
		accessToken   *models.Token
		want          string
	}{
		"neither, online scopes":            {scopes: online, accessToken: sessionAccessToken},
		"online binding, online scopes":     {online: true, scopes: online, accessToken: sessionAccessToken, want: "session-1"},
		"online binding, extended scope":    {online: true, scopes: extended, accessToken: sessionAccessToken, want: "session-1"},
		"online binding, offline scopes":    {online: true, scopes: offline, accessToken: sessionAccessToken},
		"online binding, no access token":   {online: true, scopes: online},
		"online binding, outside a session": {online: true, scopes: online, accessToken: &models.Token{}},
		"both bindings, offline scopes":     {bound: true, online: true, scopes: offline, accessToken: sessionAccessToken, want: "session-1"},
		"session binding, offline scopes":   {bound: true, scopes: offline, accessToken: sessionAccessToken, want: "session-1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := newRotationStore()
			service := NewRefreshTokenService(store, NewHandleGenerationService())
			service.SetSessionBinding(tc.bound)
			service.SetOnlineSessionBinding(tc.online)
			client := models.NewClient()
			client.ClientId = "client"

			handle, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{
				Client:           client,
				AccessToken:      tc.accessToken,
				AuthorizedScopes: tc.scopes,
			})
			require.NoError(t, err)

			require.Equal(t, tc.want, getRefreshToken(t, store, handle).SessionId)
		})
	}
}

func TestSessionGrantRevokerRevokesOnlineRefreshTokens(t *testing.T) {
	t.Parallel()
	store := &onlineRemovalStore{}
	logs := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := NewSessionGrantRevoker(nil, nil, store, nil, nil, debugLogger(logs)).RevokeOnlineRefreshTokens(ctx, formerSessionId)

	require.NoError(t, err)
	require.Equal(t, []string{formerSessionId}, store.calls)
	require.False(t, store.cancelled, "the removal is not cancelled with the request")
	require.Contains(t, logs.String(), "level=INFO")
	require.Contains(t, logs.String(), "refreshTokens=2")
	require.Contains(t, logs.String(), "sessionIdPrefix="+sessionIdPrefix(formerSessionId))
	require.NotContains(t, logs.String(), formerSessionId)
}

func TestSessionGrantRevokerLogsOneWarningWhenOnlineRevocationFails(t *testing.T) {
	t.Parallel()
	cause := errors.New("refresh store unavailable for " + formerSessionId)
	store := &onlineRemovalStore{err: cause}
	logs := &bytes.Buffer{}

	err := NewSessionGrantRevoker(nil, nil, store, nil, nil, debugLogger(logs)).RevokeOnlineRefreshTokens(context.Background(), formerSessionId)

	require.ErrorIs(t, err, cause)
	require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
	require.Contains(t, logs.String(), "*errors.errorString")
	require.NotContains(t, logs.String(), "level=INFO")
	require.NotContains(t, logs.String(), formerSessionId)
}

func TestSessionGrantRevokerOnlineRevocationNeedsAStoreAndASession(t *testing.T) {
	t.Parallel()
	logs := &bytes.Buffer{}
	require.NoError(t, NewSessionGrantRevoker(nil, nil, nil, nil, nil, debugLogger(logs)).RevokeOnlineRefreshTokens(context.Background(), formerSessionId))
	var nilRevoker *SessionGrantRevoker
	require.NoError(t, nilRevoker.RevokeOnlineRefreshTokens(context.Background(), formerSessionId))

	store := &onlineRemovalStore{}
	require.NoError(t, NewSessionGrantRevoker(nil, nil, store, nil, nil, debugLogger(logs)).RevokeOnlineRefreshTokens(context.Background(), ""))
	require.Empty(t, store.calls)
	require.Empty(t, logs.String())
}

// logoutRevocationFixture is a session store holding session-1 of bob with
// client rp, and a revoker over it.
type logoutRevocationFixture struct {
	store   *onlineRemovalStore
	logs    *bytes.Buffer
	revoker *LogoutRefreshTokenRevoker
}

func newLogoutRevocationFixture(t *testing.T, expired bool) *logoutRevocationFixture {
	t.Helper()
	clock := fixedClock{}
	sessions := sessionpkg.NewMemoryStore(clock)
	expires := clock.Now().Add(time.Hour)
	if expired {
		expires = clock.Now().Add(-time.Minute)
	}
	require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
		SessionID: "session-1",
		SubjectID: "bob",
		Created:   clock.Now().Add(-2 * time.Hour),
		Renewed:   clock.Now().Add(-2 * time.Hour),
		Expires:   expires,
		ClientIDs: []string{"rp"},
	}))
	f := &logoutRevocationFixture{store: &onlineRemovalStore{}, logs: &bytes.Buffer{}}
	f.revoker = NewLogoutRefreshTokenRevoker(f.store, sessions, clock, debugLogger(f.logs))
	return f
}

func TestLogoutRefreshTokenRevokerRevokesTheVerifiedSession(t *testing.T) {
	t.Parallel()
	f := newLogoutRevocationFixture(t, false)

	err := f.revoker.RevokeOnlineRefreshTokens(context.Background(), &contexts.LogoutNotificationContext{
		SubjectId: "bob", SessionId: "session-1", ClientIds: []string{"rp"},
	})

	require.NoError(t, err)
	require.Equal(t, []string{"session-1"}, f.store.calls)
}

func TestLogoutRefreshTokenRevokerRejectsAContextItCannotVerify(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		expired bool
		logout  *contexts.LogoutNotificationContext
	}{
		"unknown session":    {logout: &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: "session-x", ClientIds: []string{"rp"}}},
		"other subject":      {logout: &contexts.LogoutNotificationContext{SubjectId: "mallory", SessionId: "session-1", ClientIds: []string{"rp"}}},
		"no recorded client": {logout: &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: "session-1", ClientIds: []string{"other"}}},
		"no session named":   {logout: &contexts.LogoutNotificationContext{SubjectId: "bob", ClientIds: []string{"rp"}}},
		"expired session":    {expired: true, logout: &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: "session-1", ClientIds: []string{"rp"}}},
		"no logout context":  {},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLogoutRevocationFixture(t, tc.expired)

			require.NoError(t, f.revoker.RevokeOnlineRefreshTokens(context.Background(), tc.logout))

			require.Empty(t, f.store.calls)
			if tc.logout != nil {
				require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), f.logs.String())
			}
		})
	}
}

func TestLogoutRefreshTokenRevokerReturnsTheFailureLoggedOnce(t *testing.T) {
	t.Parallel()
	f := newLogoutRevocationFixture(t, false)
	cause := errors.New("refresh store unavailable")
	f.store.err = cause

	err := f.revoker.RevokeOnlineRefreshTokens(context.Background(), &contexts.LogoutNotificationContext{
		SubjectId: "bob", SessionId: "session-1", ClientIds: []string{"rp"},
	})

	require.ErrorIs(t, err, cause)
	require.Equal(t, 1, strings.Count(f.logs.String(), "level=WARN"), f.logs.String())
}

func TestLogoutRefreshTokenRevokerKeepsOfflineTokensInTheMemoryStore(t *testing.T) {
	t.Parallel()
	clock := fixedClock{}
	sessions := sessionpkg.NewMemoryStore(clock)
	require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
		SessionID: "session-1", SubjectID: "bob", Created: clock.Now(), Renewed: clock.Now(),
		Expires: clock.Now().Add(time.Hour), ClientIDs: []string{"rp"},
	}))
	refresh := storage_impl.NewRefreshTokenStore()
	for handle, scopes := range map[string][]string{
		"online":   {"openid"},
		"extended": {"openid", "offline_access_extended"},
		"offline":  {"openid", "offline_access"},
	} {
		token := models.NewRefreshToken()
		token.ClientId = "rp"
		token.SessionId = "session-1"
		token.AuthorizedScopes = scopes
		require.NoError(t, refresh.StoreRefreshToken(context.Background(), handle, token))
	}

	require.NoError(t, NewLogoutRefreshTokenRevoker(refresh, sessions, clock, nil).RevokeOnlineRefreshTokens(context.Background(),
		&contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: "session-1", ClientIds: []string{"rp"}}))

	for _, handle := range []string{"online", "extended"} {
		_, err := refresh.GetRefreshToken(context.Background(), handle)
		require.ErrorIs(t, err, storage.ErrNotFound, handle)
	}
	_, err := refresh.GetRefreshToken(context.Background(), "offline")
	require.NoError(t, err)
}
