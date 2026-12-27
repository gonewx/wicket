// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package orphanedgrants

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	services_impl "github.com/gonewx/wicket/services/impl"
	sessionpkg "github.com/gonewx/wicket/session"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// countingSessionStore counts every call.
type countingSessionStore struct {
	store sessionpkg.Store
	calls atomic.Int32
}

func (s *countingSessionStore) counted() sessionpkg.Store {
	s.calls.Add(1)
	return s.store
}

func (s *countingSessionStore) GetSession(ctx context.Context, id string) (*sessionpkg.Record, error) {
	return s.counted().GetSession(ctx, id)
}
func (s *countingSessionStore) CreateSession(ctx context.Context, record *sessionpkg.Record) error {
	return s.counted().CreateSession(ctx, record)
}
func (s *countingSessionStore) UpdateSession(ctx context.Context, record *sessionpkg.Record) error {
	return s.counted().UpdateSession(ctx, record)
}
func (s *countingSessionStore) DeleteSession(ctx context.Context, id string) error {
	return s.counted().DeleteSession(ctx, id)
}
func (s *countingSessionStore) GetSessionsBySubjectID(ctx context.Context, subject string) ([]*sessionpkg.Record, error) {
	return s.counted().GetSessionsBySubjectID(ctx, subject)
}
func (s *countingSessionStore) DeleteSessionsBySubjectID(ctx context.Context, subject string) (int, error) {
	return s.counted().DeleteSessionsBySubjectID(ctx, subject)
}
func (s *countingSessionStore) AddClientID(ctx context.Context, id, client string) error {
	return s.counted().AddClientID(ctx, id, client)
}
func (s *countingSessionStore) RenewSession(ctx context.Context, id string, renewed, expires time.Time) (*sessionpkg.Record, error) {
	return s.counted().RenewSession(ctx, id, renewed, expires)
}
func (s *countingSessionStore) TouchSession(ctx context.Context, id string, renewed time.Time) error {
	return s.counted().TouchSession(ctx, id, renewed)
}
func (s *countingSessionStore) DeleteExpired(ctx context.Context, cutoff time.Time) (int, error) {
	return s.counted().DeleteExpired(ctx, cutoff)
}

// Freeze accepts a nil session store while no session is kept, which holds
// only as long as no request asks the store.
func TestSessionStoreIsNotUsedWithoutSessions(t *testing.T) {
	for name, enabled := range map[string]bool{"sessions kept": true, "no sessions": false} {
		t.Run(name, func(t *testing.T) {
			store := &countingSessionStore{store: sessionpkg.NewMemoryStore(services_impl.NewSystemClock())}
			f := newFixture(t, setup{sessions: store})
			f.Options.ServerSideSessions.Enabled = enabled

			f.login(t, 0, alice)
			tokens := f.codeTokens(t, 0)
			f.redeem(t, gjson.Get(tokens, "refresh_token").String())
			f.accessToken(t, 0)

			f.LogoutWasCalled = false
			response, err := f.BrowserClient.Get(f.TestServer.URL + integration_common.EndSessionEndpoint +
				"?id_token_hint=" + url.QueryEscape(gjson.Get(tokens, "id_token").String()))
			require.NoError(t, err)
			_ = response.Body.Close()
			require.True(t, f.LogoutWasCalled)
			if f.LogoutRequest != nil && f.LogoutRequest.SignOutIFrameUrl != "" {
				response, err = f.BrowserClient.Get(f.LogoutRequest.SignOutIFrameUrl)
				require.NoError(t, err)
				_ = response.Body.Close()
				require.Equal(t, http.StatusOK, response.StatusCode)
			}
			f.login(t, 0, bob)
			requireBobSignedIn(t, f)

			if enabled {
				require.NotZero(t, store.calls.Load())
			} else {
				require.Zero(t, store.calls.Load())
			}
		})
	}
}
