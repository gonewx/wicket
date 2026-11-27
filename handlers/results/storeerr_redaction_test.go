// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	optmock "github.com/gonewx/wicket/config/options/mock"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	services_impl "github.com/gonewx/wicket/services/impl"
	svcmock "github.com/gonewx/wicket/services/mock"
	storage_models "github.com/gonewx/wicket/storage/models"
	test_common "github.com/gonewx/wicket/test/common"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	storeErrRedactionState       = "state-secret-8c2"
	storeErrRedactionNonce       = "nonce-secret-41e"
	storeErrRedactionDescription = "description-secret-f60"
	storeErrRedactionSessionID   = "session-secret-3b7"
)

// storeErrRedactionAuthorizeRequest is an authorize request whose raw
// parameters carry secrets an echo store would repeat.
func storeErrRedactionAuthorizeRequest() *validators_models.ValidatedAuthorizeRequest {
	request := validators_models.NewValidatedAuthorizeRequest()
	request.RedirectUri = "https://client2/callback"
	request.Raw = url.Values{
		"client_id":     {"client2"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {storeErrRedactionState},
		"nonce":         {storeErrRedactionNonce},
	}
	return request
}

// assertStoreErrRedactedResult checks an HTTP result whose store failed:
// Execute returns a redacted error unwrapping to the echo error (when
// wantErr), and neither the error nor the response carries the echo marker
// or a secret.
func assertStoreErrRedactedResult(t *testing.T, err error, wantErr bool, writer *httptest.ResponseRecorder) {
	t.Helper()
	secrets := []string{storeErrRedactionState, storeErrRedactionNonce, storeErrRedactionDescription, storeErrRedactionSessionID}
	if wantErr {
		if err == nil {
			t.Fatal("error = nil, want the redacted store failure")
		}
		if !errors.Is(err, storeerrecho.ErrEcho) {
			t.Fatalf("error %v does not unwrap to the echo store error", err)
		}
		if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
			t.Fatalf("error carries %q: %v", leaks, err)
		}
	} else if err != nil {
		t.Fatalf("error = %v, want nil", err)
	}
	response := writer.Body.String()
	for name, values := range writer.Header() {
		for _, value := range values {
			response += "\n" + name + ": " + value
		}
	}
	if leaks := storeerrecho.Leaks(response, storeerrecho.Marker); len(leaks) > 0 {
		t.Fatalf("response carries %q: %s", leaks, response)
	}
}

// storeErrRedactionResult is an HTTP result under test.
type storeErrRedactionResult interface {
	Execute(http.ResponseWriter, *http.Request) error
}

func TestStoreErrRedactionInteractionPageResults(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*storeerrecho.AuthorizationParametersMessageStore, *services_impl.ServerUrls) storeErrRedactionResult{
		"ConsentPageResult": func(store *storeerrecho.AuthorizationParametersMessageStore, urls *services_impl.ServerUrls) storeErrRedactionResult {
			options := optmock.NewTestWicketOptions().Create()
			options.UserInteraction.ConsentUrl = "/consent"
			return &ConsentPageResult{request: storeErrRedactionAuthorizeRequest(), options: options, urls: urls, authorizationParametersMessageStore: store}
		},
		"LoginPageResult": func(store *storeerrecho.AuthorizationParametersMessageStore, urls *services_impl.ServerUrls) storeErrRedactionResult {
			options := optmock.NewTestWicketOptions().Create()
			options.UserInteraction.LoginUrl = "/login"
			return &LoginPageResult{request: storeErrRedactionAuthorizeRequest(), options: options, urls: urls, authorizationParametersMessageStore: store}
		},
		"CustomRedirectResult": func(store *storeerrecho.AuthorizationParametersMessageStore, urls *services_impl.ServerUrls) storeErrRedactionResult {
			options := optmock.NewTestWicketOptions().Create()
			return &CustomRedirectResult{request: storeErrRedactionAuthorizeRequest(), redirectTarget: "/custom", options: options, urls: urls, authorizationParametersMessageStore: store}
		},
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			httpRequest := httptest.NewRequest(http.MethodGet, "https://server", nil)
			store := &storeerrecho.AuthorizationParametersMessageStore{Fail: storeerrecho.All}
			writer := httptest.NewRecorder()

			err := build(store, services_impl.NewServerUrls(httpRequest)).Execute(writer, httpRequest)

			if !store.Called("Write") {
				t.Fatal("Write was not called")
			}
			assertStoreErrRedactedResult(t, err, true, writer)
		})
	}
}

func TestStoreErrRedactionAuthorizeResult(t *testing.T) {
	t.Parallel()

	httpRequest := httptest.NewRequest(http.MethodGet, "https://server", nil)
	options := optmock.NewTestWicketOptions().Create()
	options.UserInteraction.ErrorUrl = "~/error"
	store := &storeerrecho.MessageStore[messages.ErrorMessage]{Fail: storeerrecho.All}
	response := responses_models.NewAuthorizeResponse()
	response.Error = errors.New("access_denied")
	response.ErrorDescription = storeErrRedactionDescription
	response.Request = storeErrRedactionAuthorizeRequest()
	result := newAuthorizeResult(response, options, svcmock.NewMockUserSession(), store, services_impl.NewServerUrls(httpRequest), test_common.NewStubClock())
	writer := httptest.NewRecorder()

	err := result.RedirectToErrorPage(writer, httpRequest)

	if !store.Called("Write") {
		t.Fatal("Write was not called")
	}
	assertStoreErrRedactedResult(t, err, true, writer)
}

// EndSessionResult only compares the store error with nil: a failed write
// redirects to the logout page without a logout id.
func TestStoreErrRedactionEndSessionResult(t *testing.T) {
	t.Parallel()

	httpRequest := httptest.NewRequest(http.MethodGet, "https://server", nil)
	options := optmock.NewTestWicketOptions().Create()
	options.UserInteraction.LogoutUrl = "~/logout"
	options.UserInteraction.LogoutIdParameter = "logoutId"
	store := &storeerrecho.MessageStore[messages.LogoutMessage]{Fail: storeerrecho.All}
	validated := validators_models.NewValidatedEndSessionRequest()
	validated.Client = storage_models.NewClient()
	validated.Client.ClientId = "client"
	validated.SessionId = storeErrRedactionSessionID
	validated.PostLogOutUri = "http://client/post-logout-callback"
	validation := validators_models.NewEndSessionValidationResult()
	validation.ValidatedRequest = validated
	result := newEndSessionResult(validation, options, test_common.NewStubClock(), services_impl.NewServerUrls(httpRequest), store)
	writer := httptest.NewRecorder()

	err := result.Execute(writer, httpRequest)

	if !store.Called("Write") {
		t.Fatal("Write was not called")
	}
	assertStoreErrRedactedResult(t, err, false, writer)
	if location := writer.Header().Get("Location"); location != "https://server/logout" {
		t.Fatalf("location = %q, want the logout page without a logout id", location)
	}
}
