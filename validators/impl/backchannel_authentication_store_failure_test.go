// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const backchannelRequestStoreFailureText = "backchannel request store unreachable: secret-ciba-dsn"

// failingBackchannelRequestStore is a backchannel authentication request
// store whose writes all fail.
type failingBackchannelRequestStore struct {
	*memory.MemoryBackchannelAuthenticationRequestStore
}

func (failingBackchannelRequestStore) StoreBackchannelAuthenticationRequest(context.Context, string, *storage_models.BackchannelAuthenticationRequest) error {
	return errors.New(backchannelRequestStoreFailureText)
}

// countingNotificationService records how often Notify is called.
type countingNotificationService struct{ calls int }

func (s *countingNotificationService) Notify(context.Context, *storage_models.BackchannelAuthenticationRequest) error {
	s.calls++
	return nil
}

// A failure to store the backchannel authentication request is a server
// error: it is logged with the client id and the Go type of the store error
// (errorType, DW-614), never its text, and answered with
// AuthorizeErrorsServerError, never with the store error, and no ping
// notification is sent.
func TestBackchannelAuthenticationRequestStoreFailureIsServerError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		ping      bool
		nilLogger bool
	}{
		{name: "poll"},
		{name: "ping", ping: true},
		{name: "nil logger", nilLogger: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPoll, wicket.BackchannelTokenDeliveryModesPing}
			store := memory.NewMemoryBackchannelAuthenticationRequestStore()
			validator := newCIBARequestValidator(t, options, store)
			validator.store = failingBackchannelRequestStore{MemoryBackchannelAuthenticationRequestStore: store}
			notifications := &countingNotificationService{}
			validator.notifications = notifications
			var logs bytes.Buffer
			validator.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if tt.nilLogger {
				validator.logger = nil
			}
			client := newCIBAClient(t)
			if tt.ping {
				client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
				client.ClientNotificationEndpoint = "https://client.example/ciba"
			}

			result := validator.Validate(context.Background(), url.Values{
				wicket.BackchannelAuthenticationRequestScope:                   {"openid api"},
				wicket.BackchannelAuthenticationRequestLoginHint:               {"alice"},
				wicket.BackchannelAuthenticationRequestClientNotificationToken: {"notification-token"},
			}, client)

			if !errors.Is(result.Error, wicket.AuthorizeErrorsServerError) {
				t.Fatalf("error = %v, want %v", result.Error, wicket.AuthorizeErrorsServerError)
			}
			if strings.Contains(result.Error.Error(), backchannelRequestStoreFailureText) {
				t.Fatalf("error carries the store failure: %v", result.Error)
			}
			if result.Description != "" {
				t.Fatalf("description = %q, want empty", result.Description)
			}
			if result.Request != nil {
				t.Fatalf("request = %+v, want nil", result.Request)
			}
			if notifications.calls != 0 {
				t.Fatalf("notify calls = %d, want 0", notifications.calls)
			}
			record := logs.String()
			if tt.nilLogger {
				if record != "" {
					t.Fatalf("log = %q, want none", record)
				}
				return
			}
			if strings.Count(record, "level=ERROR") != 1 ||
				!strings.Contains(record, "level=ERROR msg=\""+backchannelAuthenticationRequestStoreFailureMessage+"\" clientId=client errorType=*errors.errorString") ||
				strings.Contains(record, backchannelRequestStoreFailureText) {
				t.Fatalf("log = %q, want one store failure record for the client", record)
			}
			if strings.Contains(record, "alice") || strings.Contains(record, "notification-token") {
				t.Fatalf("log = %q, carries request parameters", record)
			}
		})
	}
}
