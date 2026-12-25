// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const (
	notifyFailureLog    = "level=ERROR msg=\"Backchannel authentication request notification failed\" clientId=client1 error="
	notifyFailureReason = "injected-notify-detail"
)

// failingNotificationTransport fails every notification with an error text
// that carries the secrets of the request, and counts them.
type failingNotificationTransport struct{ attempts chan struct{} }

func (f failingNotificationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	f.attempts <- struct{}{}
	return nil, fmt.Errorf("notify: %w", &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New(notifyFailureReason + ": " + string(body) + r.Header.Get("Authorization"))})
}

func failNotifications(attempts chan struct{}) func(*integration_common.WicketPipeline) {
	return func(p *integration_common.WicketPipeline) {
		p.Root.ServerConfig().SetBackchannelAuthenticationNotificationHttpClient(&http.Client{Transport: failingNotificationTransport{attempts}})
	}
}

// Accepting a ping request does not contact the notification endpoint, so an
// unreachable one does not matter: the request is answered and kept.
func TestPingAcceptanceIgnoresUnreachableEndpoint(t *testing.T) {
	t.Parallel()

	attempts := make(chan struct{}, 10)
	f := newPingFixture(t, nil, failNotifications(attempts))
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id": {"client1"}, "client_secret": {"secret"}, "scope": {"openid scope1"}, "login_hint": {"bob"},
		"client_notification_token": {pingToken},
	})
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Contains(t, response.Header.Get("Cache-Control"), "no-store")

	id := f.accepted(t, "openid scope1", nil)
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusPending, f.stored(t, id).Status)
	require.NoError(t, f.Root.Close())
	require.Empty(t, attempts)
	require.NotContains(t, f.logs.String(), "level=ERROR")
}

// A failed notification is logged without the secrets of the request, and the
// decision stands: the client can still poll for the result.
func TestPingFailedNotificationCanStillPoll(t *testing.T) {
	t.Parallel()

	for name, status := range map[string]int{"no answer": 0, "502": http.StatusBadGateway} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			attempts := make(chan struct{}, 10)
			var configure []func(*integration_common.WicketPipeline)
			if status == 0 {
				configure = append(configure, failNotifications(attempts))
			}
			f := newPingFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				attempts <- struct{}{}
				w.WriteHeader(status)
			}, configure...)
			id := f.accepted(t, "openid scope1", nil)
			require.NoError(t, f.approve(id, "openid", "scope1"))
			code, body := f.redeem(t, id)
			require.Equal(t, http.StatusOK, code, "redemption: %s", body)

			require.NoError(t, f.Root.Close())
			require.Len(t, attempts, 1)
			record := f.logs.String()
			require.Equal(t, 1, strings.Count(record, notifyFailureLog), record)
			if status == 0 {
				require.Equal(t, 1, strings.Count(record, notifyFailureReason), record)
			}
			for line := range strings.Lines(record) {
				if strings.Contains(line, notifyFailureLog) {
					require.NotContains(t, line, id)
					require.NotContains(t, line, "/ping")
				}
			}
			require.NotContains(t, record, pingToken)
		})
	}
}

// A redirect of the notification endpoint is not followed, whatever the policy
// of the client the host injected: the target receives nothing and the decision
// stands.
func TestPingRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()

	paths := make(chan string, 10)
	f := newPingFixture(t, func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		if r.URL.Path == "/ping" {
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}, func(p *integration_common.WicketPipeline) {
		p.Root.ServerConfig().BackchannelAuthenticationNotificationHttpClient().CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	})
	id := f.accepted(t, "openid scope1", nil)
	require.NoError(t, f.approve(id, "openid", "scope1"))
	f.requirePing(t, id, storage_models.BackchannelAuthenticationRequestStatusApproved)

	require.NoError(t, f.Root.Close())
	require.Len(t, paths, 1)
	require.Equal(t, "/ping", <-paths)
	require.Equal(t, 1, strings.Count(f.logs.String(), notifyFailureLog))
	stored, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, stored.Status)
}
