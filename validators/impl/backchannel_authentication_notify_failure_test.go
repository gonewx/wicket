// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const (
	notifyFailureToken    = "secret-notification-token"
	notifyFailureEndpoint = "https://client.example/ciba-callback"
)

// hookedNotificationService runs fail for each notified request and keeps
// the last one together with the context it was notified with.
type hookedNotificationService struct {
	calls   int
	ctx     context.Context
	request *storage_models.BackchannelAuthenticationRequest
	fail    func(*storage_models.BackchannelAuthenticationRequest) error
}

func (s *hookedNotificationService) Notify(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	s.calls++
	s.ctx = ctx
	s.request = request
	if s.fail == nil {
		return nil
	}
	return s.fail(request)
}

// observedRemovalStore records the state of the context each removal gets and
// optionally fails the removal.
type observedRemovalStore struct {
	*memory.MemoryBackchannelAuthenticationRequestStore
	removals  int
	ctxErr    error
	remaining time.Duration
	bounded   bool
	fail      func(requestID string) error
}

func (s *observedRemovalStore) RemoveBackchannelAuthenticationRequest(ctx context.Context, requestID string) error {
	s.removals++
	s.ctxErr = ctx.Err()
	var deadline time.Time
	deadline, s.bounded = ctx.Deadline()
	s.remaining = time.Until(deadline)
	if s.fail != nil {
		return s.fail(requestID)
	}
	return s.MemoryBackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequest(ctx, requestID)
}

// A failed ping notification is a server error: it is logged without the
// secrets of the request, the stored request is removed, and the result
// carries nothing of the failure.
func TestBackchannelAuthenticationNotifyFailureIsServerError(t *testing.T) {
	t.Parallel()

	plainFailure := func(*storage_models.BackchannelAuthenticationRequest) error {
		return errors.New("notification endpoint refused")
	}
	urlError := func() error {
		return &url.Error{Op: "Post", URL: notifyFailureEndpoint + "?tenant=hidden", Err: errors.New("connection refused")}
	}
	tests := []struct {
		name       string
		notify     func(*storage_models.BackchannelAuthenticationRequest) error
		remove     func(requestID string) error
		canceled   bool
		nilLogger  bool
		wantReason string
		wantRemove string
	}{
		{name: "notify fails", notify: plainFailure, wantReason: "notification endpoint refused"},
		{
			name:       "notify and remove fail",
			notify:     plainFailure,
			remove:     func(string) error { return errors.New("store unreachable") },
			wantReason: "notification endpoint refused",
			wantRemove: "*errors.errorString",
		},
		{name: "context canceled", notify: plainFailure, canceled: true, wantReason: "notification endpoint refused"},
		{
			name: "secrets in error text",
			notify: func(r *storage_models.BackchannelAuthenticationRequest) error {
				return fmt.Errorf("notify %s token %s at %s: peer reset", r.RequestId, r.ClientNotificationToken, r.ClientNotificationEndpoint)
			},
			remove: func(requestID string) error {
				return fmt.Errorf("delete %s token %s at %s: row locked", requestID, notifyFailureToken, notifyFailureEndpoint)
			},
			wantReason: "peer reset",
			wantRemove: "*errors.errorString",
		},
		{
			name:       "url error",
			notify:     func(*storage_models.BackchannelAuthenticationRequest) error { return urlError() },
			wantReason: "connection refused",
		},
		{
			name: "wrapped and nested url error",
			notify: func(*storage_models.BackchannelAuthenticationRequest) error {
				return fmt.Errorf("notify: %w", &url.Error{Op: "Post", URL: notifyFailureEndpoint + "?tenant=hidden", Err: urlError()})
			},
			remove:     func(string) error { return fmt.Errorf("remove: %w", urlError()) },
			wantReason: "connection refused",
			wantRemove: "*fmt.wrapError",
		},
		{name: "nil logger", notify: plainFailure, nilLogger: true},
		{
			name:      "nil logger, remove fails",
			notify:    plainFailure,
			remove:    func(string) error { return errors.New("store unreachable") },
			nilLogger: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}
			memoryStore := memory.NewMemoryBackchannelAuthenticationRequestStore()
			store := &observedRemovalStore{MemoryBackchannelAuthenticationRequestStore: memoryStore, fail: tt.remove}
			validator := newCIBARequestValidator(t, options, memoryStore)
			validator.store = store
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			notifications := &hookedNotificationService{fail: func(r *storage_models.BackchannelAuthenticationRequest) error {
				if stored, err := memoryStore.FindBackchannelAuthenticationRequest(context.Background(), r.RequestId); err != nil || stored == nil {
					t.Errorf("stored request at notification = %v, %v; want one", stored, err)
				}
				if tt.canceled {
					cancel()
				}
				return tt.notify(r)
			}}
			validator.notifications = notifications
			var logs bytes.Buffer
			validator.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if tt.nilLogger {
				validator.logger = nil
			}

			result := validator.Validate(ctx, notifyFailureValues(), notifyFailureClient(t))

			if result.Error != wicket.AuthorizeErrorsServerError {
				t.Fatalf("error = %v, want %v", result.Error, wicket.AuthorizeErrorsServerError)
			}
			if result.Description != "" || result.Request != nil {
				t.Fatalf("description = %q, request = %+v; want none", result.Description, result.Request)
			}
			if notifications.calls != 1 || store.removals != 1 {
				t.Fatalf("notify calls = %d, removals = %d; want 1 each", notifications.calls, store.removals)
			}
			if store.ctxErr != nil || !store.bounded || store.remaining <= 0 || store.remaining > 5*time.Second {
				t.Fatalf("removal context: err = %v, bounded = %v, remaining = %v", store.ctxErr, store.bounded, store.remaining)
			}
			requestID := notifications.request.RequestId
			if tt.remove == nil {
				stored, err := memoryStore.FindBackchannelAuthenticationRequest(context.Background(), requestID)
				if !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("stored request = %v, %v; want removed", stored, err)
				}
			}

			record := logs.String()
			if tt.nilLogger {
				if record != "" {
					t.Fatalf("log = %q, want none", record)
				}
				return
			}
			lines := strings.Split(strings.TrimSpace(record), "\n")
			want := [][2]string{{backchannelAuthenticationRequestNotificationFailureMessage, tt.wantReason}}
			if tt.wantRemove != "" {
				want = append(want, [2]string{backchannelAuthenticationRequestRemovalFailureMessage, tt.wantRemove})
			}
			if len(lines) != len(want) {
				t.Fatalf("log = %q, want %d records", record, len(want))
			}
			// The notification failure keeps its redacted text under error;
			// the removal is a store failure and names only the Go type of
			// the store error under errorType (DW-614).
			for i, w := range want {
				attr := " error="
				if w[0] == backchannelAuthenticationRequestRemovalFailureMessage {
					attr = " errorType="
				}
				if !strings.Contains(lines[i], "level=ERROR msg=\""+w[0]+"\" clientId=client"+attr) || !strings.Contains(lines[i], w[1]) {
					t.Fatalf("record = %q, want %q with %q", lines[i], w[0], w[1])
				}
			}
			for _, secret := range []string{requestID, notifyFailureToken, notifyFailureEndpoint, "client.example", "hidden", "alice", "store unreachable", "row locked"} {
				if strings.Contains(record, secret) {
					t.Fatalf("log = %q, carries %q", record, secret)
				}
			}
		})
	}
}

// A successful ping notification keeps the stored request and logs nothing.
func TestBackchannelAuthenticationNotifySuccessKeepsRequest(t *testing.T) {
	t.Parallel()

	options := config_options.NewWicketOptions()
	options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}
	memoryStore := memory.NewMemoryBackchannelAuthenticationRequestStore()
	store := &observedRemovalStore{MemoryBackchannelAuthenticationRequestStore: memoryStore}
	validator := newCIBARequestValidator(t, options, memoryStore)
	validator.store = store
	notifications := &hookedNotificationService{}
	validator.notifications = notifications
	var logs bytes.Buffer
	validator.logger = slog.New(slog.NewTextHandler(&logs, nil))

	result := validator.Validate(context.Background(), notifyFailureValues(), notifyFailureClient(t))

	if result.Error != nil || result.Request == nil {
		t.Fatalf("result = %v, %+v; want success", result.Error, result.Request)
	}
	stored, err := memoryStore.FindBackchannelAuthenticationRequest(context.Background(), result.Request.RequestId)
	if err != nil || stored == nil {
		t.Fatalf("stored request = %v, %v; want kept", stored, err)
	}
	if notifications.calls != 1 || store.removals != 0 || logs.Len() != 0 {
		t.Fatalf("notify calls = %d, removals = %d, log = %q", notifications.calls, store.removals, logs.String())
	}
}

// notifyContextKey tags the context Validate is called with.
type notifyContextKey struct{}

// The ping notification is sent with the context of the request being
// validated, so that canceling the request aborts the notification (DW-537).
func TestBackchannelAuthenticationNotifyReceivesRequestContext(t *testing.T) {
	t.Parallel()

	options := config_options.NewWicketOptions()
	options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}
	memoryStore := memory.NewMemoryBackchannelAuthenticationRequestStore()
	validator := newCIBARequestValidator(t, options, memoryStore)
	notifications := &hookedNotificationService{}
	validator.notifications = notifications

	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), notifyContextKey{}, "request-context"))
	defer cancel()
	result := validator.Validate(ctx, notifyFailureValues(), notifyFailureClient(t))
	cancel()

	if result.Error != nil || result.Request == nil {
		t.Fatalf("result = %v, %+v; want success", result.Error, result.Request)
	}
	if notifications.calls != 1 || notifications.ctx == nil {
		t.Fatalf("notify calls = %d, ctx = %v; want one call with a context", notifications.calls, notifications.ctx)
	}
	if got := notifications.ctx.Value(notifyContextKey{}); got != "request-context" {
		t.Fatalf("notify context value = %v, want the request context's", got)
	}
	if err := notifications.ctx.Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("notify context error after canceling the request = %v, want context.Canceled", err)
	}
}

// Overlapping secrets leave no remainder of the longer one behind, and empty
// ones are not replaced.
func TestRedactBackchannelAuthenticationRequestError(t *testing.T) {
	t.Parallel()

	got := redactBackchannelAuthenticationRequestError(errors.New("a red-long b red c"), &storage_models.BackchannelAuthenticationRequest{
		RequestId:               "red",
		ClientNotificationToken: "red-long",
	})
	if got.Error() != "a [redacted] b [redacted] c" {
		t.Fatalf("text = %q", got)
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
