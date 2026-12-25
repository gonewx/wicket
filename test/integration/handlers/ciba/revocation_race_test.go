// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// updateHookStore runs a hook once, on the goroutine of the token request,
// right before or right after the first update that writes a request with the
// given status. What the hook does falls between two steps of the token
// endpoint every time, without waiting for it.
type updateHookStore struct {
	storage.BackchannelAuthenticationRequestStore

	mu            sync.Mutex
	status        storage_models.BackchannelAuthenticationRequestStatus
	before, after func()
}

func (s *updateHookStore) hook(status storage_models.BackchannelAuthenticationRequestStatus, before, after func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.before, s.after = status, before, after
}

func (s *updateHookStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	var before, after func()
	if data.Status == s.status {
		before, after = s.before, s.after
		s.before, s.after = nil, nil
	}
	s.mu.Unlock()
	if before != nil {
		before()
	}
	err := s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
	if after != nil {
		after()
	}
	return err
}

func newRevocationRaceFixture(t *testing.T) (*redemptionFixture, *updateHookStore, *storage_impl.ReferenceTokenStore) {
	t.Helper()
	hooks := &updateHookStore{}
	reference, configure := withReferenceTokens()
	f := newRedemptionFixture(t, configure, func(p *integration_common.WicketPipeline) {
		cfg := p.Root.ServerConfig()
		hooks.BackchannelAuthenticationRequestStore = cfg.BackchannelAuthenticationRequestStore()
		cfg.SetBackchannelAuthenticationRequestStore(hooks)
	})
	return f, hooks, reference
}

// revokeOnce returns a hook that revokes the grants of user 123 and reports
// through ran that it was called.
func (f *redemptionFixture) revokeOnce(t *testing.T, client string, ran *bool) func() {
	return func() {
		*ran = true
		if err := godi.GetRequired[services.PersistedGrantService](f.Root).RemoveAllGrantsAsync(context.Background(), "123", client, ""); err != nil {
			t.Errorf("revoke: %v", err)
		}
	}
}

var revocationScopes = map[string]string{"every client": "", "one client": "client1"}

// The grants of the user are revoked after the token endpoint has read the
// request and before it writes it back: as consumed when the request was
// approved, with the time of the poll when it is pending. The request is then
// no valid grant any more, which is not a server error, and the write does
// not bring it back.
func TestBackchannelRequestRevokedBeforeItIsWrittenBack(t *testing.T) {
	const scope = "openid scope1 offline_access"
	for stateName, state := range map[string]struct {
		start func(*redemptionFixture, *testing.T) string
		write storage_models.BackchannelAuthenticationRequestStatus
	}{
		"redemption": {
			func(f *redemptionFixture, t *testing.T) string { return f.approved(t, scope) },
			storage_models.BackchannelAuthenticationRequestStatusConsumed,
		},
		"poll": {
			func(f *redemptionFixture, t *testing.T) string { return f.pending(t, scope) },
			storage_models.BackchannelAuthenticationRequestStatusPending,
		},
	} {
		for scopeName, client := range revocationScopes {
			t.Run(stateName+", "+scopeName, func(t *testing.T) {
				f, hooks, reference := newRevocationRaceFixture(t)
				id := state.start(f, t)
				refreshTokens := f.refresh.stored.Load()
				var revoked bool
				hooks.hook(state.write, f.revokeOnce(t, client, &revoked), nil)

				status, body := f.redeem(t, id)

				require.True(t, revoked, "the revocation ran within the request")
				requireInvalidGrant(t, status, body)
				requireNoTokens(t, body)
				require.Equal(t, refreshTokens, f.refresh.stored.Load(), "refresh tokens stored by the refused redemption")
				requireNoReferenceTokens(t, reference)
				_, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
				require.ErrorIs(t, err, storage.ErrNotFound)
			})
		}
	}
}

// A redemption that has already consumed the request when the grants are
// revoked, and stores its tokens afterwards, still delivers them: the
// documentation tells hosts to disable the account first and to revoke again.
func TestBackchannelRedemptionInProgressOutlivesTheRevocation(t *testing.T) {
	for name, client := range revocationScopes {
		t.Run(name, func(t *testing.T) {
			f, hooks, _ := newRevocationRaceFixture(t)
			id := f.approved(t, "openid scope1 offline_access")
			var revoked bool
			hooks.hook(storage_models.BackchannelAuthenticationRequestStatusConsumed, nil, f.revokeOnce(t, client, &revoked))

			status, body := f.redeem(t, id)

			require.True(t, revoked, "the revocation ran within the request")
			require.Equal(t, http.StatusOK, status, "redemption: %s", body)
			renew := url.Values{
				"grant_type": {"refresh_token"}, "client_id": {"client1"}, "client_secret": {"secret"},
				"refresh_token": {gjson.Get(body, "refresh_token").String()},
			}
			status, body = f.post(t, integration_common.TokenEndpoint, renew)
			require.Equal(t, http.StatusOK, status, "refresh: %s", body)

			// Revoking again reaches the tokens stored meanwhile.
			f.revokeOnce(t, client, &revoked)()
			renew.Set("refresh_token", gjson.Get(body, "refresh_token").String())
			status, body = f.post(t, integration_common.TokenEndpoint, renew)
			requireInvalidGrant(t, status, body)
		})
	}
}

// A poll whose write-back fails for any other reason stays a server error.
func TestBackchannelPollWithAFailingStoreIsAServerError(t *testing.T) {
	f := newRedemptionFixture(t)
	id := f.pending(t, "openid scope1")
	f.requests.failing.Store(true)
	status, body := f.redeem(t, id)
	requireServerError(t, status, body)
}
