// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const pingToken = "secret-notification-token"

// receivedPing is a notification as the client received it, with the status
// the request had in the store at that moment.
type receivedPing struct {
	method, contentType, authorization, body string
	status                                   storage_models.BackchannelAuthenticationRequestStatus
}

// pingFixture is a CIBA pipeline whose client1 uses ping and whose
// notification endpoint is a TLS server of the test.
type pingFixture struct {
	*redemptionFixture
	received chan receivedPing
	logs     *lockedLog
}

type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// allowDeliveryModes sets the delivery modes before the configuration is
// frozen.
func allowDeliveryModes(modes ...string) func(*integration_common.WicketPipeline) {
	return func(p *integration_common.WicketPipeline) {
		godi.GetRequired[*config_options.WicketOptions](p.Root).BackchannelAuthentication.AllowedDeliveryModes = modes
	}
}

func newPingFixture(t *testing.T, respond http.HandlerFunc, configure ...func(*integration_common.WicketPipeline)) *pingFixture {
	t.Helper()
	f := &pingFixture{received: make(chan receivedPing, 16), logs: &lockedLog{}}
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		ping := receivedPing{method: r.Method, contentType: r.Header.Get("Content-Type"), authorization: r.Header.Get("Authorization"), body: body.String()}
		if stored, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), gjson.Get(ping.body, "auth_req_id").String()); err == nil {
			ping.status = stored.Status
		}
		f.received <- ping
		if respond != nil {
			respond(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(endpoint.Close)
	f.redemptionFixture = newRedemptionFixture(t, append([]func(*integration_common.WicketPipeline){
		allowDeliveryModes(wicket.BackchannelTokenDeliveryModesPoll, wicket.BackchannelTokenDeliveryModesPing),
		func(p *integration_common.WicketPipeline) {
			p.Clients[0].BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
			p.Clients[0].ClientNotificationEndpoint = endpoint.URL + "/ping"
			cfg := p.Root.ServerConfig()
			cfg.SetBackchannelAuthenticationNotificationHttpClient(&http.Client{Transport: endpoint.Client().Transport})
			cfg.SetLogger(slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		},
	}, configure...)...)
	return f
}

// request sends a CIBA request; a nil value of extra removes the parameter.
func (f *redemptionFixture) request(t *testing.T, scope string, extra url.Values) (int, string) {
	t.Helper()
	form := url.Values{
		"client_id": {"client1"}, "client_secret": {"secret"}, "scope": {scope}, "login_hint": {"bob"},
		"client_notification_token": {pingToken},
	}
	for name, values := range extra {
		if values == nil {
			form.Del(name)
			continue
		}
		form[name] = values
	}
	return f.post(t, integration_common.BackchannelAuthenticationEndpoint, form)
}

func (f *redemptionFixture) accepted(t *testing.T, scope string, extra url.Values) string {
	t.Helper()
	status, body := f.request(t, scope, extra)
	require.Equal(t, http.StatusOK, status, "ciba: %s", body)
	id := gjson.Get(body, "auth_req_id").String()
	require.NotEmpty(t, id)
	return id
}

func (f *redemptionFixture) approve(id string, scopes ...string) error {
	return f.Root.NewBackchannelAuthenticationDecisionService().Approve(context.Background(), id, nil, scopes)
}

func (f *redemptionFixture) requireTokenError(t *testing.T, id, want string) {
	t.Helper()
	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusBadRequest, status, "redemption: %s", body)
	require.Equal(t, want, gjson.Get(body, "error").String())
}

// ping waits for the next notification.
func (f *pingFixture) ping(t *testing.T) receivedPing {
	t.Helper()
	select {
	case ping := <-f.received:
		return ping
	case <-time.After(30 * time.Second):
		t.Fatal("no notification was received")
		return receivedPing{}
	}
}

// requireNoMorePings closes the container, which waits for every notification
// in flight, and asserts that none was left.
func (f *pingFixture) requireNoMorePings(t *testing.T) {
	t.Helper()
	require.NoError(t, f.Root.Close())
	require.Empty(t, f.received)
}

func (f *pingFixture) requirePing(t *testing.T, id string, status storage_models.BackchannelAuthenticationRequestStatus) {
	t.Helper()
	require.Equal(t, receivedPing{
		method: http.MethodPost, contentType: "application/json", authorization: "Bearer " + pingToken,
		body: `{"auth_req_id":"` + id + `"}`, status: status,
	}, f.ping(t))
}

func TestPingApprovalOverHttp(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	id := f.accepted(t, "openid scope1", nil)
	require.Empty(t, f.received, "notified while the request was pending")
	f.requireTokenError(t, id, "authorization_pending")

	require.NoError(t, f.approve(id, "openid", "scope1"))
	f.requirePing(t, id, storage_models.BackchannelAuthenticationRequestStatusApproved)
	// The interval does not hold a client back once the request is decided.
	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "redemption: %s", body)

	f.requireNoMorePings(t)
	require.NotContains(t, f.logs.String(), pingToken)
}

func TestPingDenialOverHttp(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	id := f.accepted(t, "openid scope1", nil)

	require.NoError(t, f.Root.NewBackchannelAuthenticationDecisionService().Deny(context.Background(), id))
	f.requirePing(t, id, storage_models.BackchannelAuthenticationRequestStatusDenied)
	f.requireTokenError(t, id, "access_denied")

	f.requireNoMorePings(t)
}

func TestPingExpiryOverHttp(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	id := f.accepted(t, "openid scope1", nil)
	pending := f.stored(t, id)
	expired := *pending
	expired.ExpirationTime = time.Now().Add(-time.Second)
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &expired, pending.Version))

	f.requireTokenError(t, id, "expired_token")
	require.ErrorIs(t, f.approve(id, "openid", "scope1"), services.ErrBackchannelAuthenticationRequestExpired)
	f.requireTokenError(t, id, "expired_token")

	f.requireNoMorePings(t)
}

func TestRevokedRequestCannotBeApproved(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	id := f.accepted(t, "openid scope1", nil)
	require.NoError(t, godi.GetRequired[services.PersistedGrantService](f.Root).RemoveAllGrantsAsync(context.Background(), "123", "", ""))

	require.ErrorIs(t, f.approve(id, "openid", "scope1"), storage.ErrNotFound)
	f.requireTokenError(t, id, "invalid_grant")

	f.requireNoMorePings(t)
}

// resend is what docs/api-contracts.md shows a host that has to send a
// notification itself.
func resend(ctx context.Context, requests storage.BackchannelAuthenticationRequestStore, notifications services.BackchannelAuthenticationNotificationService, requestID string) error {
	request, err := requests.FindBackchannelAuthenticationRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if !request.ExpirationTime.IsZero() && request.ExpirationTime.Before(time.Now()) {
		return nil // expired: the client knows from expires_in
	}
	switch request.Status {
	case storage_models.BackchannelAuthenticationRequestStatusApproved,
		storage_models.BackchannelAuthenticationRequestStatusDenied:
		return notifications.Notify(ctx, request)
	}
	return nil // still pending, or already redeemed
}

func TestPingResendAfterDirectStoreWrite(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	send := func(id string) error {
		return resend(context.Background(), f.requests, f.Root.NewBackchannelAuthenticationNotificationService(), id)
	}
	id := f.accepted(t, "openid scope1", nil)
	require.NoError(t, send(id))
	require.Empty(t, f.received, "a pending request is not notified")

	pending := f.stored(t, id)
	approved := *pending
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &approved, pending.Version))
	require.Empty(t, f.received, "writing to the store sends nothing")
	require.NoError(t, send(id))
	f.requirePing(t, id, storage_models.BackchannelAuthenticationRequestStatusApproved)
	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "redemption: %s", body)
	require.NoError(t, send(id))

	f.requireNoMorePings(t)
}

func TestPingRequiresNotificationToken(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	for name, tc := range map[string]struct {
		token []string
		valid bool
	}{
		"missing":            {nil, false},
		"empty":              {[]string{""}, false},
		"1025 characters":    {[]string{strings.Repeat("a", 1025)}, false},
		"illegal characters": {[]string{"a b"}, false},
		"1024 characters":    {[]string{strings.Repeat("a", 1024)}, true},
	} {
		status, body := f.request(t, "openid scope1", url.Values{"client_notification_token": tc.token})
		if tc.valid {
			require.Equal(t, http.StatusOK, status, "%s: %s", name, body)
			continue
		}
		require.Equal(t, http.StatusBadRequest, status, "%s: %s", name, body)
		require.Equal(t, "invalid_request", gjson.Get(body, "error").String(), name)
	}

	// A poll client needs none, and what it sends is not checked.
	poll := newRedemptionFixture(t)
	poll.accepted(t, "openid scope1", url.Values{"client_notification_token": nil})
	poll.accepted(t, "openid scope1", url.Values{"client_notification_token": {"a b"}})
}

func TestPingRequiresHttpsEndpoint(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{"", "http://client.example/hidden", "/hidden"} {
		f := newPingFixture(t, nil, func(p *integration_common.WicketPipeline) {
			p.Clients[0].ClientNotificationEndpoint = endpoint
		})
		before := f.logs.String()
		status, body := f.request(t, "openid scope1", nil)
		require.Equal(t, http.StatusBadRequest, status, "%q: %s", endpoint, body)
		require.Equal(t, "invalid_request", gjson.Get(body, "error").String())
		logged := strings.TrimPrefix(f.logs.String(), before)
		require.Equal(t, 1, strings.Count(logged, "level=WARN"), logged)
		require.Contains(t, logged, "clientId=client1")
		require.NotContains(t, logged, "hidden")
		require.NotContains(t, logged, pingToken)
	}
}

func TestPushDeliveryIsRefused(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{wicket.BackchannelTokenDeliveryModesPush, "carrier-pigeon"} {
		f := newPingFixture(t, nil, allowDeliveryModes("poll", "ping", mode), func(p *integration_common.WicketPipeline) {
			p.Clients[0].BackchannelTokenDeliveryMode = mode
		})
		status, body := f.request(t, "openid scope1", nil)
		require.Equal(t, http.StatusBadRequest, status, "%s: %s", mode, body)
		require.Equal(t, "invalid_request", gjson.Get(body, "error").String())
	}
}

func TestPingClientPollingIsThrottled(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil)
	status, body := f.request(t, "openid scope1", nil)
	require.Equal(t, http.StatusOK, status, "ciba: %s", body)
	require.Equal(t, int64(5), gjson.Get(body, "interval").Int())
	id := gjson.Get(body, "auth_req_id").String()

	f.requireTokenError(t, id, "authorization_pending")
	f.requireTokenError(t, id, "slow_down")
	require.Equal(t, 10, f.stored(t, id).PollInterval)
}

func TestDiscoveryAdvertisesEffectiveDeliveryModes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		configured []string
		want       []any
	}{
		"default":       {nil, []any{"poll"}},
		"poll and ping": {[]string{"poll", "ping"}, []any{"poll", "ping"}},
		"own order":     {[]string{"ping", "poll"}, []any{"ping", "poll"}},
		"with push":     {[]string{"push", "ping"}, []any{"ping"}},
		"repeated":      {[]string{"ping", "poll", "ping", "poll"}, []any{"ping", "poll"}},
	} {
		var configure []func(*integration_common.WicketPipeline)
		if tc.configured != nil {
			configure = append(configure, allowDeliveryModes(tc.configured...))
		}
		document := newRedemptionFixture(t, configure...).discovery(t)
		require.Equal(t, tc.want, document["backchannel_token_delivery_modes_supported"], name)
		require.Contains(t, document, "backchannel_authentication_endpoint", name)
		require.Contains(t, document["grant_types_supported"], wicket.GrantTypeBackchannelAuthentication, name)
	}
}

func TestDiscoveryWithoutDeliveryModeOmitsCiba(t *testing.T) {
	t.Parallel()
	full := newRedemptionFixture(t).discovery(t)
	for name, configured := range map[string][]string{"none": {}, "unsupported": {"push"}} {
		f := newRedemptionFixture(t, allowDeliveryModes(configured...))
		document := f.discovery(t)
		for _, key := range []string{"backchannel_authentication_endpoint", "backchannel_token_delivery_modes_supported", "backchannel_user_code_parameter_supported"} {
			require.Contains(t, full, key)
			require.NotContains(t, document, key, name)
		}
		var others []any
		for _, grant := range full["grant_types_supported"].([]any) {
			if grant != wicket.GrantTypeBackchannelAuthentication {
				others = append(others, grant)
			}
		}
		require.NotEmpty(t, others)
		require.Equal(t, others, document["grant_types_supported"], name)

		status, body := f.request(t, "openid scope1", nil)
		require.Equal(t, http.StatusBadRequest, status, "%s: %s", name, body)
		require.Equal(t, "invalid_request", gjson.Get(body, "error").String())
	}
}
