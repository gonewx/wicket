// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// keptLogoutStore keeps the message written last.
type keptLogoutStore struct {
	storage.MessageStore[messages.LogoutMessage]
	message *messages.Message[*messages.LogoutMessage]
	err     error
}

func (s *keptLogoutStore) Write(_ context.Context, message *messages.Message[*messages.LogoutMessage]) (string, error) {
	s.message = message
	return "handle", s.err
}

// endSessionScope resolves what the end session results take from the request
// scope.
type endSessionScope struct {
	emptyScope
	fixture *endSessionResultTests
	store   storage.MessageStore[messages.LogoutMessage]
}

func (s endSessionScope) GetService(service reflect.Type) any {
	switch service {
	case reflect.TypeFor[*config_options.WicketOptions]():
		return s.fixture.options
	case reflect.TypeFor[services.SystemClock]():
		return s.fixture.subject.clock
	case reflect.TypeFor[services.ServerUrls]():
		return s.fixture.urls
	case reflect.TypeFor[storage.MessageStore[messages.LogoutMessage]]():
		return s.store
	}
	return nil
}

var _ godi.Provider = endSessionScope{}

func validEndSessionResult() *validators_models.EndSessionValidationResult {
	result := validators_models.NewEndSessionValidationResult()
	request := validators_models.NewValidatedEndSessionRequest()
	request.Client = storage_models.NewClient()
	request.Client.ClientId = "client"
	request.PostLogOutUri = "https://client/signed-out?tenant=1"
	request.State = "s1"
	request.Raw = url.Values{
		"id_token_hint":                     {"token"},
		"post_logout_redirect_uri":          {request.PostLogOutUri},
		"state":                             {"s1"},
		"custom":                            {"kept"},
		messages.LogoutHintSessionParameter: {"from the request"},
	}
	result.ValidatedRequest = request
	return result
}

func TestSubjectEndSessionResultNamesItsTarget(t *testing.T) {
	session, unknown := "sid", ""
	for name, tc := range map[string]struct {
		hint *string
		want url.Values
	}{
		"session of the hint": {hint: &session, want: url.Values{"state": {"s1"}, "custom": {"kept"}, messages.LogoutHintSessionParameter: {"sid"}}},
		"unknown session":     {hint: &unknown, want: url.Values{"state": {"s1"}, "custom": {"kept"}, messages.LogoutHintSessionParameter: {""}}},
		"nothing to compare":  {want: url.Values{"state": {"s1"}, "custom": {"kept"}}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture, store := newEndSessionResultTests(), &keptLogoutStore{}
			result := validEndSessionResult()
			request := httptest.NewRequest(http.MethodGet, "https://server", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), endSessionScope{fixture: fixture, store: store}))
			recorder := httptest.NewRecorder()

			err := NewSubjectEndSessionResult(result, LogoutTarget{SubjectId: "bob", HintSessionId: tc.hint}).Execute(recorder, request)

			require.NoError(t, err)
			require.Equal(t, "https://server/logout?logoutId=handle", recorder.Header().Get("Location"))
			require.Equal(t, fixture.subject.clock.Now().Unix(), store.message.Created)
			require.Equal(t, "client", store.message.Data.ClientId)
			require.Equal(t, "bob", store.message.Data.SubjectId)
			require.Equal(t, "https://client/signed-out?tenant=1", store.message.Data.PostLogoutRedirectUri)
			require.Equal(t, tc.want, url.Values(store.message.Data.Parameters))
			require.Equal(t, validEndSessionResult(), result, "the validation result is left alone")
		})
	}
}

func TestSubjectEndSessionResultWithoutHandle(t *testing.T) {
	invalid := validators_models.NewEndSessionValidationResult()
	invalid.Error = errors.New("invalid")
	for name, tc := range map[string]struct {
		result *validators_models.EndSessionValidationResult
		store  *keptLogoutStore
	}{
		"invalid request": {result: invalid, store: &keptLogoutStore{}},
		"failing store":   {result: validEndSessionResult(), store: &keptLogoutStore{err: errors.New("unavailable")}},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://server", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), endSessionScope{fixture: newEndSessionResultTests(), store: tc.store}))
			recorder := httptest.NewRecorder()

			require.NoError(t, NewSubjectEndSessionResult(tc.result, LogoutTarget{SubjectId: "bob"}).Execute(recorder, request))

			require.Equal(t, "https://server/logout", recorder.Header().Get("Location"))
			require.Equal(t, tc.result == invalid, tc.store.message == nil)
		})
	}
}
