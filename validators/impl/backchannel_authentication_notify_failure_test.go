// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const (
	notifyFailureToken    = "secret-notification-token"
	notifyFailureEndpoint = "https://client.example/ciba-callback"
)

// observedRemovalStore counts the writes and removals of requests.
type observedRemovalStore struct {
	*memory.MemoryBackchannelAuthenticationRequestStore
	writes, removals int
}

func (s *observedRemovalStore) StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, request *storage_models.BackchannelAuthenticationRequest) error {
	s.writes++
	return s.MemoryBackchannelAuthenticationRequestStore.StoreBackchannelAuthenticationRequest(ctx, requestID, request)
}

func (s *observedRemovalStore) RemoveBackchannelAuthenticationRequest(ctx context.Context, requestID string) error {
	s.removals++
	return s.MemoryBackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequest(ctx, requestID)
}

func newPingRequestValidator(t *testing.T) (*BackchannelAuthenticationRequestValidator, *observedRemovalStore, *bytes.Buffer) {
	t.Helper()
	options := config_options.NewWicketOptions()
	options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}
	store := &observedRemovalStore{MemoryBackchannelAuthenticationRequestStore: memory.NewMemoryBackchannelAuthenticationRequestStore()}
	validator := newCIBARequestValidator(t, options, store.MemoryBackchannelAuthenticationRequestStore)
	validator.store = store
	logs := &bytes.Buffer{}
	validator.logger = slog.New(slog.NewTextHandler(logs, nil))
	return validator, store, logs
}

// Accepting a ping request stores it, pending, with all its notification
// needs; the request is not removed again and nothing is logged.
func TestBackchannelAuthenticationPingRequestIsKept(t *testing.T) {
	t.Parallel()

	for _, nilLogger := range []bool{false, true} {
		validator, store, logs := newPingRequestValidator(t)
		if nilLogger {
			validator.logger = nil
		}
		ctx, cancel := context.WithCancel(context.Background())

		result := validator.Validate(ctx, notifyFailureValues(), notifyFailureClient(t))
		cancel()

		if result.Error != nil || result.Request == nil {
			t.Fatalf("result = %v, %+v; want success", result.Error, result.Request)
		}
		stored, err := store.FindBackchannelAuthenticationRequest(context.Background(), result.Request.RequestId)
		if err != nil || stored == nil {
			t.Fatalf("stored request = %v, %v; want kept", stored, err)
		}
		if stored.Status != storage_models.BackchannelAuthenticationRequestStatusPending || stored.DeliveryMode != wicket.BackchannelTokenDeliveryModesPing ||
			stored.ClientNotificationToken != notifyFailureToken || stored.ClientNotificationEndpoint != notifyFailureEndpoint {
			t.Fatalf("stored request = %+v", stored)
		}
		if store.writes != 1 || store.removals != 0 || logs.Len() != 0 {
			t.Fatalf("writes = %d, removals = %d, log = %q", store.writes, store.removals, logs.String())
		}
	}
}

// A ping request that could not be notified is refused before it is stored.
// Only a mistake in the client configuration is logged, without the endpoint.
func TestBackchannelAuthenticationPingRequestMustBeNotifiable(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		token, endpoint string
		reason          string
	}{
		"no token":           {endpoint: notifyFailureEndpoint},
		"illegal token":      {token: "a b", endpoint: notifyFailureEndpoint},
		"no endpoint":        {token: notifyFailureToken, reason: "empty"},
		"http endpoint":      {token: notifyFailureToken, endpoint: "http://client.example/hidden", reason: "https"},
		"nothing notifiable": {reason: "empty"},
	} {
		for _, nilLogger := range []bool{false, true} {
			validator, store, logs := newPingRequestValidator(t)
			if nilLogger {
				validator.logger = nil
			}
			client := notifyFailureClient(t)
			client.ClientNotificationEndpoint = tt.endpoint
			values := notifyFailureValues()
			values.Set(wicket.BackchannelAuthenticationRequestClientNotificationToken, tt.token)

			result := validator.Validate(context.Background(), values, client)

			if result.Error != wicket.TokenErrorsInvalidRequest || result.Request != nil {
				t.Fatalf("%s: result = %v, %+v; want %v", name, result.Error, result.Request, wicket.TokenErrorsInvalidRequest)
			}
			if store.writes != 0 {
				t.Fatalf("%s: writes = %d, want none", name, store.writes)
			}
			record := logs.String()
			if tt.reason == "" || nilLogger {
				if record != "" {
					t.Fatalf("%s: log = %q, want none", name, record)
				}
				continue
			}
			if strings.Count(record, "level=") != 1 || !strings.Contains(record, "level=WARN") ||
				!strings.Contains(record, "clientId=client ") || !strings.Contains(record, tt.reason) {
				t.Fatalf("%s: log = %q, want one warning naming the client and %q", name, record, tt.reason)
			}
			for _, secret := range []string{notifyFailureToken, "client.example", "hidden", "alice"} {
				if strings.Contains(record, secret) {
					t.Fatalf("%s: log = %q, carries %q", name, record, secret)
				}
			}
		}
	}
}

func notifyFailureValues() url.Values {
	return url.Values{
		wicket.BackchannelAuthenticationRequestScope:                   {"openid api"},
		wicket.BackchannelAuthenticationRequestLoginHint:               {"alice"},
		wicket.BackchannelAuthenticationRequestClientNotificationToken: {notifyFailureToken},
	}
}

func notifyFailureClient(t *testing.T) *storage_models.Client {
	t.Helper()
	client := newCIBAClient(t)
	client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
	client.ClientNotificationEndpoint = notifyFailureEndpoint
	return client
}
