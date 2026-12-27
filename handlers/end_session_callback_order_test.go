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
	"strings"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type revokerFunc func()

func (f revokerFunc) RevokeOnlineRefreshTokens(context.Context, *contexts.LogoutNotificationContext) error {
	f()
	return nil
}

type deliveryFunc func()

func (f deliveryFunc) SendLogoutNotificationsAsync(*contexts.LogoutNotificationContext) error {
	f()
	return nil
}

// unwrappingWriter hides Flush and offers the wrapped writer through Unwrap.
type unwrappingWriter struct{ http.ResponseWriter }

func (w unwrappingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// opaqueWriter offers neither Flush nor Unwrap.
type opaqueWriter struct{ http.ResponseWriter }

// failingFlushWriter supports flushing, but fails.
type failingFlushWriter struct{ http.ResponseWriter }

func (failingFlushWriter) FlushError() error { return errors.New("connection reset") }

// failingWriter hands every write to fail.
type failingWriter struct {
	http.ResponseWriter
	fail func() error
}

func (w failingWriter) Write([]byte) (int, error) { return 0, w.fail() }

// loadLogoutCallback runs one callback load that writes to w and returns the
// error of the handler and what it logged.
func loadLogoutCallback(ctx context.Context, w http.ResponseWriter, store *fakeLogoutContextStore, revoke, deliver func()) (string, error) {
	options := config_options.NewWicketOptions()
	logs := &bytes.Buffer{}
	handler := NewEndSessionCallbackHandler(
		&fakeEndSessionRequestValidator{callbackResult: validators_models.NewEndSessionCallbackValidationResult()},
		deliveryFunc(deliver),
		store,
		handlerClock{},
		options,
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
	handler.SetOnlineRefreshTokenRevoker(revokerFunc(revoke))
	request := httptest.NewRequest(http.MethodGet, "https://wicket.test/connect/endsession/callback?endSessionId=the-handle", nil)
	request = request.WithContext(hosting.ContextWithScope(ctx, optionsScope{options: options}))
	err := handler.Process(w, request)
	return logs.String(), err
}

func TestEndSessionCallbackSendsThePageBeforeDelivery(t *testing.T) {
	t.Parallel()

	for name, wrap := range map[string]func(http.ResponseWriter) http.ResponseWriter{
		"plain":      func(w http.ResponseWriter) http.ResponseWriter { return w },
		"unwrapping": func(w http.ResponseWriter) http.ResponseWriter { return unwrappingWriter{w} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			revoked, delivered := 0, 0

			logs, err := loadLogoutCallback(t.Context(), wrap(recorder), freshLogoutContextStore(), func() {
				revoked++
				if recorder.Flushed || recorder.Body.Len() != 0 || len(recorder.Header()) != 0 {
					t.Error("the response was started before the refresh tokens were revoked")
				}
			}, func() {
				delivered++
				if !recorder.Flushed || !strings.Contains(recorder.Body.String(), "<html>") {
					t.Errorf("the page was not sent before the delivery: flushed %t, body %q", recorder.Flushed, recorder.Body)
				}
			})

			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if revoked != 1 || delivered != 1 {
				t.Fatalf("revoked %d and delivered %d times, want once each", revoked, delivered)
			}
			if logs != "" {
				t.Fatalf("unexpected log:\n%s", logs)
			}
		})
	}
}

// A page that cannot be sent early still arrives whole, after the delivery.
func TestEndSessionCallbackWithoutFlushSupport(t *testing.T) {
	t.Parallel()

	for name, wrap := range map[string]func(http.ResponseWriter) http.ResponseWriter{
		"not supported": func(w http.ResponseWriter) http.ResponseWriter { return opaqueWriter{w} },
		"failing":       func(w http.ResponseWriter) http.ResponseWriter { return failingFlushWriter{w} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			delivered := 0

			logs, err := loadLogoutCallback(t.Context(), wrap(recorder), freshLogoutContextStore(), func() {}, func() { delivered++ })

			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "<body>") {
				t.Fatalf("status %d, body %q", recorder.Code, recorder.Body)
			}
			if delivered != 1 {
				t.Fatalf("delivered %d times, want once", delivered)
			}
			if strings.Count(logs, "\n") != 1 || !strings.Contains(logs, "level=DEBUG") {
				t.Fatalf("want exactly one DEBUG record, got:\n%s", logs)
			}
		})
	}
}

// These cases also held while the page was written after the delivery; they
// keep the new order from losing a notification.
func TestEndSessionCallbackDeliversWhenThePageCannotBeWritten(t *testing.T) {
	t.Parallel()

	t.Run("error", func(t *testing.T) {
		t.Parallel()
		delivered := 0
		broken := errors.New("broken pipe")
		w := failingWriter{httptest.NewRecorder(), func() error { return broken }}

		_, err := loadLogoutCallback(t.Context(), w, freshLogoutContextStore(), func() {}, func() { delivered++ })

		if !errors.Is(err, broken) {
			t.Fatalf("Process = %v, want the write error", err)
		}
		if delivered != 1 {
			t.Fatalf("delivered %d times, want once", delivered)
		}
	})

	t.Run("browser gone", func(t *testing.T) {
		t.Parallel()
		delivered := 0
		ctx, leave := context.WithCancel(t.Context())
		defer leave()
		w := failingWriter{httptest.NewRecorder(), func() error { leave(); return ctx.Err() }}

		_, err := loadLogoutCallback(ctx, w, freshLogoutContextStore(), func() {}, func() { delivered++ })

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Process = %v, want the write error", err)
		}
		if delivered != 1 {
			t.Fatalf("delivered %d times, want once", delivered)
		}
	})

	t.Run("panic", func(t *testing.T) {
		t.Parallel()
		delivered := 0
		w := failingWriter{httptest.NewRecorder(), func() error { panic(http.ErrAbortHandler) }}

		func() {
			defer func() {
				if recover() == nil {
					t.Error("the panic of the writer was swallowed")
				}
			}()
			_, _ = loadLogoutCallback(t.Context(), w, freshLogoutContextStore(), func() {}, func() { delivered++ })
		}()

		if delivered != 1 {
			t.Fatalf("delivered %d times, want once", delivered)
		}
	})
}

// A callback that delivers nothing does not flush either, as before.
func TestEndSessionCallbackWithoutLogoutContextDoesNotFlush(t *testing.T) {
	t.Parallel()

	stale := freshLogoutContextStore()
	stale.message.Created = handlerNow.Add(-301 * time.Second).Unix()
	for name, store := range map[string]*fakeLogoutContextStore{
		"stale":      stale,
		"missing":    {},
		"unreadable": {err: errors.New("store down")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			acted := func() { t.Error("acted without a usable logout context") }

			_, err := loadLogoutCallback(t.Context(), recorder, store, acted, acted)

			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if recorder.Flushed || !strings.Contains(recorder.Body.String(), "<body>") {
				t.Fatalf("flushed %t, body %q", recorder.Flushed, recorder.Body)
			}
		})
	}
}
