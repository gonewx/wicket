// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// TestStoreErrRedactionAuthorizeCallbackHandler drives Process through a
// failing read of the consent answer: the error names the operation and the
// store error type, reaches the echo store error, and neither the error, the
// response nor the log carries the echo marker or the consent key.
func TestStoreErrRedactionAuthorizeCallbackHandler(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	subject := callbackSubject(t)
	consent := &storeerrecho.ConsentMessageStore{Fail: storeerrecho.All}
	handler := NewAuthorizeCallbackHandler(
		&fakeAuthorizeRequestValidator{result: validators_models.NewAuthorizeRequestValidationResult(validRequest())},
		&fakeInteractionGenerator{response: responses_models.NewInteractionResponse()},
		&fakeAuthorizeResponseGenerator{response: responses_models.NewAuthorizeResponse()},
		&fakeUserSession{user: subject},
		consent,
		nil,
		slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
	request, values := callbackRequest()
	key := consentRequestKey(subject, values)
	recorder := httptest.NewRecorder()

	err := handler.Process(recorder, request)

	if !consent.Called("Read") {
		t.Fatal("Read was not called")
	}
	if err == nil {
		t.Fatal("error = nil, want the redacted store failure")
	}
	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error %v does not unwrap to the echo store error", err)
	}
	if want := "read consent message: *storeerrecho.Error"; err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	for what, text := range map[string]string{"error": err.Error(), "response": recorder.Body.String(), "log": logs.String()} {
		if leaks := storeerrecho.Leaks(text, key, "some-nonce"); len(leaks) > 0 {
			t.Fatalf("%s carries %q: %s", what, leaks, text)
		}
	}
}

// TestStoreErrRedactionEndSessionCallbackHandler drives Process through a
// failing read of the logout context: the page still renders, and the Warn
// record names only the Go type of the store error under errorType.
func TestStoreErrRedactionEndSessionCallbackHandler(t *testing.T) {
	t.Parallel()

	const endSessionID = "end-session-id-secret-e05"
	var logs bytes.Buffer
	options := config_options.NewWicketOptions()
	store := &storeerrecho.MessageStore[contexts.LogoutNotificationContext]{Fail: storeerrecho.All}
	handler := NewEndSessionCallbackHandler(
		&fakeEndSessionRequestValidator{callbackResult: validators_models.NewEndSessionCallbackValidationResult()},
		&recordingBackchannelLogout{},
		store,
		handlerClock{},
		options,
		slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
	recorder := httptest.NewRecorder()
	target := "https://wicket.test/connect/endsession/callback?" + url.Values{wicket.UIConstantsDefaultRoutePathParamsEndSessionCallback: {endSessionID}}.Encode()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), optionsScope{options: options}))

	err := handler.Process(recorder, request)

	if !store.Called("Read") {
		t.Fatal("Read was not called")
	}
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	record := logs.String()
	if !strings.Contains(record, `msg="end-session callback: cannot read logout context" errorType=*storeerrecho.Error`) {
		t.Fatalf("log = %q, want the Warn record with errorType", record)
	}
	for what, text := range map[string]string{"response": recorder.Body.String(), "log": record} {
		if leaks := storeerrecho.Leaks(text, endSessionID); len(leaks) > 0 {
			t.Fatalf("%s carries %q: %s", what, leaks, text)
		}
	}
}

// TestStoreErrRedactionEndSessionCallbackBackChannelFailure logs a
// back-channel logout failure holding a redacted store error by the store
// error's Go type only.
func TestStoreErrRedactionEndSessionCallbackBackChannelFailure(t *testing.T) {
	t.Parallel()

	const sessionID = "session-id-secret-b41"
	failure := &storeerrecho.Error{Method: "Store.GetSession", Args: []string{sessionID}}
	backChannel := &recordingBackchannelLogout{err: fmt.Errorf("back-channel logout: %w", storeerr.Wrap("get session", failure))}

	record := processRevokingCallback(t, freshLogoutContextStore(), backChannel, nil)

	if len(backChannel.sent) != 1 {
		t.Fatalf("back-channel logout ran %d times, want 1", len(backChannel.sent))
	}
	if !strings.Contains(record, `msg="end-session callback: back-channel logout failed" errorType=*storeerrecho.Error`) || strings.Contains(record, " error=") {
		t.Fatalf("log = %q, want the Warn record with errorType only", record)
	}
	if leaks := storeerrecho.Leaks(record, sessionID); len(leaks) > 0 {
		t.Fatalf("log carries %q: %s", leaks, record)
	}
}

// TestStoreErrRedactionPushedAuthorizationStoreFailure logs a push failure
// holding a redacted store error by the store error's Go type only.
func TestStoreErrRedactionPushedAuthorizationStoreFailure(t *testing.T) {
	t.Parallel()

	const handle = "pushed-handle-secret-3c8"
	var logs bytes.Buffer
	failure := &storeerrecho.Error{Method: "PushedAuthorizationRequestStore.StorePushedAuthorizationRequest", Args: []string{handle}}
	pusher := &pushRecorder{err: fmt.Errorf("pushedauth: %w", storeerr.Wrap("store pushed authorization request", failure))}
	handler := NewPushedAuthorizationRequestHandler(pushClientValidator{}, &pushRequestValidator{}, pusher,
		slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	body := "client_secret=" + pushTestSecret + "&response_type=code&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid"
	request := httptest.NewRequest(http.MethodPost, "/connect/pushedauthorization", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()

	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	record := logs.String()
	if !strings.Contains(record, `msg="pushed authorization request could not be stored" clientId=push.client errorType=*storeerrecho.Error`) || strings.Contains(record, " error=") {
		t.Fatalf("log = %q, want the store failure with errorType only", record)
	}
	for what, text := range map[string]string{"response": recorder.Body.String(), "log": record} {
		if leaks := storeerrecho.Leaks(text, handle); len(leaks) > 0 {
			t.Fatalf("%s carries %q: %s", what, leaks, text)
		}
	}
}
