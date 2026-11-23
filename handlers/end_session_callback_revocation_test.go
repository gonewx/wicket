// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// callbackEvents records what the callback handed the logout context to, in
// order.
type callbackEvents struct{ order []string }

type orderedRefreshRevoker struct {
	events  *callbackEvents
	revoked []*contexts.LogoutNotificationContext
	err     error
}

func (r *orderedRefreshRevoker) RevokeOnlineRefreshTokens(ctx context.Context, logout *contexts.LogoutNotificationContext) error {
	r.events.order = append(r.events.order, "revoke")
	r.revoked = append(r.revoked, logout)
	return r.err
}

type orderedBackchannelLogout struct {
	events *callbackEvents
	sent   []*contexts.LogoutNotificationContext
}

func (b *orderedBackchannelLogout) SendLogoutNotificationsAsync(notification *contexts.LogoutNotificationContext) error {
	b.events.order = append(b.events.order, "deliver")
	b.sent = append(b.sent, notification)
	return nil
}

// processRevokingCallback runs one callback load with the given back-channel
// service (nil for none) and revoker, requires the page to render and
// returns what the handler logged.
func processRevokingCallback(t *testing.T, store *fakeLogoutContextStore, backChannel services.BackchannelLogoutService, revoker OnlineRefreshTokenRevoker) string {
	t.Helper()
	options := config_options.NewWicketOptions()
	logs := &bytes.Buffer{}
	handler := NewEndSessionCallbackHandler(
		&fakeEndSessionRequestValidator{callbackResult: validators_models.NewEndSessionCallbackValidationResult()},
		backChannel,
		store,
		handlerClock{},
		options,
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
	handler.SetOnlineRefreshTokenRevoker(revoker)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://wicket.test/connect/endsession/callback?endSessionId=the-handle", nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), optionsScope{options: options}))
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	return logs.String()
}

func TestEndSessionCallbackHandlerRevokesOnlineRefreshTokens(t *testing.T) {
	t.Parallel()

	t.Run("revokes before back-channel delivery from one read", func(t *testing.T) {
		t.Parallel()
		events := &callbackEvents{}
		store := freshLogoutContextStore()
		revoker := &orderedRefreshRevoker{events: events}
		backChannel := &orderedBackchannelLogout{events: events}

		processRevokingCallback(t, store, backChannel, revoker)

		if got := events.order; len(got) != 2 || got[0] != "revoke" || got[1] != "deliver" {
			t.Fatalf("order = %v, want [revoke deliver]", got)
		}
		if len(store.read) != 1 {
			t.Fatalf("logout context read %d times, want once", len(store.read))
		}
		if revoker.revoked[0] != store.message.Data || backChannel.sent[0] != store.message.Data {
			t.Fatal("the revoker and the back-channel service were not handed the stored logout context")
		}
	})

	t.Run("revokes without a back-channel service", func(t *testing.T) {
		t.Parallel()
		revoker := &orderedRefreshRevoker{events: &callbackEvents{}}

		processRevokingCallback(t, freshLogoutContextStore(), nil, revoker)

		if len(revoker.revoked) != 1 {
			t.Fatalf("revoked %d times, want 1", len(revoker.revoked))
		}
	})

	t.Run("stale logout context revokes nothing", func(t *testing.T) {
		t.Parallel()
		events := &callbackEvents{}
		store := freshLogoutContextStore()
		store.message.Created = handlerNow.Add(-301 * time.Second).Unix()
		revoker := &orderedRefreshRevoker{events: events}

		processRevokingCallback(t, store, &orderedBackchannelLogout{events: events}, revoker)

		if len(events.order) != 0 {
			t.Fatalf("a stale logout context triggered %v", events.order)
		}
	})

	t.Run("missing logout context revokes nothing", func(t *testing.T) {
		t.Parallel()
		revoker := &orderedRefreshRevoker{events: &callbackEvents{}}

		processRevokingCallback(t, &fakeLogoutContextStore{}, nil, revoker)

		if len(revoker.revoked) != 0 {
			t.Fatal("revoked without a logout context")
		}
	})

	t.Run("failed revocation still renders and delivers without a handler log", func(t *testing.T) {
		t.Parallel()
		events := &callbackEvents{}
		revoker := &orderedRefreshRevoker{events: events, err: errors.New("refresh store unavailable")}
		backChannel := &orderedBackchannelLogout{events: events}

		logs := processRevokingCallback(t, freshLogoutContextStore(), backChannel, revoker)

		if len(backChannel.sent) != 1 {
			t.Fatalf("back-channel logout sent %d contexts, want 1", len(backChannel.sent))
		}
		if logs != "" {
			t.Fatalf("the handler logged a revocation failure the revoker already logged:\n%s", logs)
		}
	})

	t.Run("without a revoker nothing is revoked", func(t *testing.T) {
		t.Parallel()
		events := &callbackEvents{}
		backChannel := &orderedBackchannelLogout{events: events}

		processRevokingCallback(t, freshLogoutContextStore(), backChannel, nil)

		if got := events.order; len(got) != 1 || got[0] != "deliver" {
			t.Fatalf("order = %v, want [deliver]", got)
		}
	})
}
