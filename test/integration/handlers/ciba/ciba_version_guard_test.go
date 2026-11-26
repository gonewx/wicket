// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const (
	// concurrentCibaRedemptions is how many token requests race for one
	// approved auth_req_id.
	concurrentCibaRedemptions = 10
	// cibaBarrierTimeout bounds how long a read waits for its siblings, so a
	// path that reads fewer times than expected still finishes.
	cibaBarrierTimeout = 5 * time.Second
)

// raceRequestStore wraps the CIBA request store the fixture installs. Once
// armed, every find performs the read and then blocks until the expected
// number of readers has arrived (or the timeout passes), so every racing
// redemption holds the approved record before any of them writes. A
// pending write-back hook runs once, just before the first update that
// writes a pending record (the poll's write-back), and lets another writer
// act on the inner store first.
type raceRequestStore struct {
	storage.BackchannelAuthenticationRequestStore

	mu       sync.Mutex
	armed    bool
	expected int
	arrived  int
	release  chan struct{}
	onPoll   func(inner storage.BackchannelAuthenticationRequestStore)
}

func (s *raceRequestStore) arm(expected int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed = true
	s.expected = expected
	s.arrived = 0
	s.release = make(chan struct{})
}

func (s *raceRequestStore) beforePollWriteBack(hook func(inner storage.BackchannelAuthenticationRequestStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onPoll = hook
}

func (s *raceRequestStore) FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*storage_models.BackchannelAuthenticationRequest, error) {
	// Read first, then wait: every racing reader holds its result before any
	// of them is released to write.
	request, err := s.BackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(ctx, requestID)
	s.mu.Lock()
	release := s.release
	armed := s.armed
	if armed {
		s.arrived++
		if s.arrived == s.expected {
			close(s.release)
		}
	}
	s.mu.Unlock()
	if armed {
		select {
		case <-release:
		case <-time.After(cibaBarrierTimeout):
		case <-ctx.Done():
		}
	}
	return request, err
}

func (s *raceRequestStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	var hook func(storage.BackchannelAuthenticationRequestStore)
	if data.Status == storage_models.BackchannelAuthenticationRequestStatusPending {
		hook, s.onPoll = s.onPoll, nil
	}
	s.mu.Unlock()
	if hook != nil {
		hook(s.BackchannelAuthenticationRequestStore)
	}
	return s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
}

// newVersionGuardFixture is the redemption fixture with a raceRequestStore
// around the request store it installs.
func newVersionGuardFixture(t *testing.T) (*redemptionFixture, *raceRequestStore) {
	t.Helper()
	race := &raceRequestStore{}
	f := newRedemptionFixture(t, func(p *integration_common.WicketPipeline) {
		cfg := p.Root.ServerConfig()
		race.BackchannelAuthenticationRequestStore = cfg.BackchannelAuthenticationRequestStore()
		cfg.SetBackchannelAuthenticationRequestStore(race)
	})
	return f, race
}

// pending opens a CIBA request for scope and returns its auth_req_id; the
// request stays pending.
func (f *redemptionFixture) pending(t *testing.T, scope string) string {
	t.Helper()
	status, body := f.post(t, integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id":     {"client1"},
		"client_secret": {"secret"},
		"scope":         {scope},
		"login_hint":    {"bob"},
	})
	require.Equal(t, http.StatusOK, status, "ciba: %s", body)
	id := gjson.Get(body, "auth_req_id").String()
	require.NotEmpty(t, id, "ciba: %s", body)
	return id
}

// settleAs returns a hook that records status on the request id with the
// version it reads, as the host's authentication device would.
func settleAs(t *testing.T, id string, status storage_models.BackchannelAuthenticationRequestStatus) func(storage.BackchannelAuthenticationRequestStore) {
	return func(inner storage.BackchannelAuthenticationRequestStore) {
		read, err := inner.FindBackchannelAuthenticationRequest(context.Background(), id)
		if err != nil {
			t.Errorf("host find: %v", err)
			return
		}
		settled := *read
		settled.Status = status
		if err := inner.UpdateBackchannelAuthenticationRequest(context.Background(), id, &settled, read.Version); err != nil {
			t.Errorf("host update: %v", err)
		}
	}
}

func requireNoTokens(t *testing.T, body string) {
	t.Helper()
	for _, field := range []string{"access_token", "refresh_token", "id_token"} {
		require.Empty(t, gjson.Get(body, field).String(), "the refused redemption answered %s: %s", field, body)
	}
}

// Derived from: OpenID Connect CIBA Core 1.0, sections 5 and 11. An approved
// auth_req_id is exchanged for tokens once. Ten token requests that have all
// read the approved request race to mark it consumed; exactly one is
// answered with tokens, every other one with invalid_grant and no token, and
// only one refresh token is stored.
func TestBackchannelConcurrentRedemptionIssuesOnce(t *testing.T) {
	f, race := newVersionGuardFixture(t)
	id := f.approved(t, "openid scope1 offline_access")
	countBefore := f.refresh.stored.Load()

	race.arm(concurrentCibaRedemptions)
	type outcome struct {
		status int
		body   string
		err    error
	}
	results := make([]outcome, concurrentCibaRedemptions)
	var wg sync.WaitGroup
	for i := 0; i < concurrentCibaRedemptions; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.TokenEndpoint, url.Values{
				"grant_type":    {wicket.GrantTypeBackchannelAuthentication},
				"client_id":     {"client1"},
				"client_secret": {"secret"},
				"auth_req_id":   {id},
			})
			if err != nil {
				results[i] = outcome{err: err}
				return
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			results[i] = outcome{status: response.StatusCode, body: string(body), err: err}
		}(i)
	}
	wg.Wait()

	winners := 0
	for i, r := range results {
		require.NoError(t, r.err, "redemption %d", i)
		switch r.status {
		case http.StatusOK:
			require.NotEmpty(t, gjson.Get(r.body, "access_token").String(), "redemption %d: %s", i, r.body)
			winners++
		default:
			requireInvalidGrant(t, r.status, r.body)
			requireNoTokens(t, r.body)
		}
	}
	require.Equal(t, 1, winners, "concurrent redemptions answered with tokens")
	require.Equal(t, countBefore+1, f.refresh.stored.Load(), "refresh tokens stored by the concurrent redemptions")
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusConsumed, f.stored(t, id).Status)
}

// Derived from: OpenID Connect CIBA Core 1.0, sections 10.1 and 11. While
// the client polls a pending request the user decides; the provider must
// not lose that decision. The host approves after the poll read the request
// as pending and before the poll writes its poll time back: the write-back
// conflicts, the poll answers from the approved request with tokens, and the
// request ends consumed instead of falling back to pending.
func TestBackchannelPollRacingApprovalIssuesTokens(t *testing.T) {
	f, race := newVersionGuardFixture(t)
	id := f.pending(t, "openid scope1")
	race.beforePollWriteBack(settleAs(t, id, storage_models.BackchannelAuthenticationRequestStatusApproved))

	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "poll: %s", body)
	require.NotEmpty(t, gjson.Get(body, "access_token").String(), "no access token: %s", body)
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusConsumed, f.stored(t, id).Status)
}

// Derived from: OpenID Connect CIBA Core 1.0, sections 10.1 and 11. As
// above, with the host denying: the poll answers access_denied and the
// request stays denied.
func TestBackchannelPollRacingDenialAnswersAccessDenied(t *testing.T) {
	f, race := newVersionGuardFixture(t)
	id := f.pending(t, "openid scope1")
	race.beforePollWriteBack(settleAs(t, id, storage_models.BackchannelAuthenticationRequestStatusDenied))

	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusBadRequest, status, "poll: %s", body)
	require.Equal(t, wicket.TokenErrorsAccessDenied.Error(), gjson.Get(body, "error").String(), "poll: %s", body)
	requireNoTokens(t, body)
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusDenied, f.stored(t, id).Status)
}
