// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	test_common "github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// fakeConsentMessageStore is an in-memory consent store keyed by identifier.
type fakeConsentMessageStore struct {
	entries map[string]*messages.Message[*messages.ConsentResponse]
}

func newFakeConsentMessageStore() *fakeConsentMessageStore {
	return &fakeConsentMessageStore{entries: make(map[string]*messages.Message[*messages.ConsentResponse])}
}

func (s *fakeConsentMessageStore) Write(ctx context.Context, id string, message *messages.Message[*messages.ConsentResponse]) error {
	s.entries[id] = message
	return nil
}

func (s *fakeConsentMessageStore) Read(ctx context.Context, id string) (*messages.Message[*messages.ConsentResponse], error) {
	return s.entries[id], nil
}

func (s *fakeConsentMessageStore) Delete(ctx context.Context, id string) error {
	delete(s.entries, id)
	return nil
}

func callbackSubject(t *testing.T) *claims.ClaimsPrincipal {
	t.Helper()
	subject, err := models.NewLocalUser(models.WithLocalUserSubjectId("some-subject")).CreatePrincipal()
	if err != nil {
		t.Fatalf("create principal: %v", err)
	}
	return subject
}

func callbackRequest() (*http.Request, url.Values) {
	values := url.Values{
		wicket.AuthorizeRequestClientId: {"some-client"},
		wicket.AuthorizeRequestScope:    {"openid"},
		wicket.AuthorizeRequestNonce:    {"some-nonce"},
	}
	target := "https://wicket.test" + wicket.ProtocolRoutePathsAuthorizeCallback + "?" + values.Encode()
	return httptest.NewRequest(http.MethodGet, target, nil), values
}

func newCallbackHandler(
	subject *claims.ClaimsPrincipal,
	interaction *responses_models.InteractionResponse,
	store *fakeConsentMessageStore,
) *AuthorizeCallbackHandler {
	return NewAuthorizeCallbackHandler(
		&fakeAuthorizeRequestValidator{result: validators_models.NewAuthorizeRequestValidationResult(validRequest())},
		&fakeInteractionGenerator{response: interaction},
		&fakeAuthorizeResponseGenerator{response: responses_models.NewAuthorizeResponse()},
		&fakeUserSession{user: subject},
		store,
		nil,
		nil,
	)
}

func grantedConsentMessage() *messages.Message[*messages.ConsentResponse] {
	consent := messages.NewConsentResponse()
	consent.ScopesValuesConsented = []string{"openid"}
	return messages.NewMessage(consent)
}

func TestAuthorizeCallbackHandlerResumeDispatch(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		interaction *responses_models.InteractionResponse
		seed        func(subject *claims.ClaimsPrincipal, values url.Values, store *fakeConsentMessageStore)
		assert      func(t *testing.T, result endpointResult)
	}{
		"valid consent answer resumes to authorize result": {
			interaction: responses_models.NewInteractionResponse(),
			seed: func(subject *claims.ClaimsPrincipal, values url.Values, store *fakeConsentMessageStore) {
				_ = store.Write(context.Background(), consentRequestKey(subject, values), grantedConsentMessage())
			},
			assert: func(t *testing.T, result endpointResult) {
				if _, ok := result.(*results.AuthorizeResult); !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
			},
		},
		"login return without consent resumes to authorize result": {
			interaction: responses_models.NewInteractionResponse(),
			seed:        func(*claims.ClaimsPrincipal, url.Values, *fakeConsentMessageStore) {},
			assert: func(t *testing.T, result endpointResult) {
				if _, ok := result.(*results.AuthorizeResult); !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
			},
		},
		"missing consent answer builds error authorize result": {
			interaction: responses_models.NewInteractionResponse(),
			seed: func(subject *claims.ClaimsPrincipal, values url.Values, store *fakeConsentMessageStore) {
				_ = store.Write(context.Background(), consentRequestKey(subject, values), &messages.Message[*messages.ConsentResponse]{})
			},
			assert: func(t *testing.T, result endpointResult) {
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
				if authorizeResult.Response.Error == nil {
					t.Fatal("response error = nil, want non-nil")
				}
			},
		},
		"no consent message with consent interaction builds consent page result": {
			interaction: &responses_models.InteractionResponse{IsConsent: true},
			seed:        func(*claims.ClaimsPrincipal, url.Values, *fakeConsentMessageStore) {},
			assert: func(t *testing.T, result endpointResult) {
				if _, ok := result.(*results.ConsentPageResult); !ok {
					t.Fatalf("result = %T, want *results.ConsentPageResult", result)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := callbackSubject(t)
			req, values := callbackRequest()
			store := newFakeConsentMessageStore()
			tt.seed(subject, values, store)

			handler := newCallbackHandler(subject, tt.interaction, store)
			result, err := handler.result(req)
			if err != nil {
				t.Fatalf("result: %v", err)
			}
			tt.assert(t, result)
		})
	}
}

func TestAuthorizeCallbackHandlerConsumesConsentMessage(t *testing.T) {
	t.Parallel()

	subject := callbackSubject(t)
	req, values := callbackRequest()
	store := newFakeConsentMessageStore()
	_ = store.Write(context.Background(), consentRequestKey(subject, values), grantedConsentMessage())

	handler := newCallbackHandler(subject, responses_models.NewInteractionResponse(), store)
	if _, err := handler.result(req); err != nil {
		t.Fatalf("result: %v", err)
	}

	if len(store.entries) != 0 {
		t.Fatalf("consent store entries = %d, want 0 (consumed)", len(store.entries))
	}
}

func TestAuthorizeCallbackHandlerRejectsNonGet(t *testing.T) {
	t.Parallel()

	subject := callbackSubject(t)
	store := newFakeConsentMessageStore()
	handler := newCallbackHandler(subject, responses_models.NewInteractionResponse(), store)

	req := httptest.NewRequest(http.MethodPost, "https://wicket.test"+wicket.ProtocolRoutePathsAuthorizeCallback, nil)
	rec := httptest.NewRecorder()
	if err := handler.Process(rec, req); err != nil {
		t.Fatalf("process: %v", err)
	}
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

// TestAuthorizeCallbackHandlerRecoverParameters verifies the two recovery
// forms with a parameters store configured: a callback that carries a stored
// handle resolves the stored parameters, while a callback without a handle
// keeps its inline parameters instead of having them blanked by an
// empty-handle read.
func TestAuthorizeCallbackHandlerRecoverParameters(t *testing.T) {
	t.Parallel()

	handler := &AuthorizeCallbackHandler{parameters: test_common.NewQueryStringAuthorizationParametersMessageStore()}

	req, values := callbackRequest()
	if got, err := handler.recoverParameters(req); err != nil || got.Encode() != values.Encode() {
		t.Fatalf("recovered without handle = %q, want inline %q", got.Encode(), values.Encode())
	}

	stored := url.Values{wicket.AuthorizeRequestClientId: {"stored-client"}}
	target := "https://wicket.test" + wicket.ProtocolRoutePathsAuthorizeCallback + "?" +
		url.Values{wicket.AuthorizationParamsStoreMessageStoreIdParameterName: {stored.Encode()}}.Encode()
	if got, err := handler.recoverParameters(httptest.NewRequest(http.MethodGet, target, nil)); err != nil || got.Encode() != stored.Encode() {
		t.Fatalf("recovered with handle = %q, want stored %q", got.Encode(), stored.Encode())
	}
}

// The empty consent answer branch answers the client, so it consumes the
// pushed request the callback resumed.
func TestAuthorizeCallbackHandlerEmptyConsentConsumesPushedRequest(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		consumeErr error
		wantErr    bool
	}{
		"consumed once":          {},
		"infrastructure failure": {consumeErr: errors.New("boom"), wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := callbackSubject(t)
			req, values := callbackRequest()
			store := newFakeConsentMessageStore()
			_ = store.Write(context.Background(), consentRequestKey(subject, values), &messages.Message[*messages.ConsentResponse]{})

			handler := newCallbackHandler(subject, responses_models.NewInteractionResponse(), store)
			handler.base.validator = &fakeAuthorizeRequestValidator{result: validators_models.NewAuthorizeRequestValidationResult(pushedRequest())}
			consumer := &recordingConsumer{err: tt.consumeErr}
			handler.SetPushedAuthorizationConsumer(consumer)

			result, err := handler.result(req)
			if len(consumer.calls) != 1 || consumer.calls[0] != consumptionTestURI+"|some-client" {
				t.Fatalf("consumed %v, want once", consumer.calls)
			}
			if tt.wantErr {
				if err == nil {
					t.Fatalf("result = %T, nil; want an error", result)
				}
				return
			}
			if err != nil {
				t.Fatalf("result: %v", err)
			}
			authorizeResult, ok := result.(*results.AuthorizeResult)
			if !ok || authorizeResult.Response.Error == nil {
				t.Fatalf("result = %#v, want an error authorize result", result)
			}
		})
	}
}
