// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	storeErrInteractionSubject  = "subject-storeerr-interaction"
	storeErrInteractionClient   = "client-storeerr-interaction"
	storeErrInteractionSession  = "session-storeerr-interaction"
	storeErrInteractionMessage  = "message-id-storeerr-interaction"
	storeErrInteractionScope    = "scope-storeerr-interaction"
	storeErrInteractionStoreKey = "store-key-storeerr-interaction"
)

func TestStoreErrRedactionInteractionConsentService(t *testing.T) {
	t.Parallel()
	client := &storage_models.Client{ClientId: storeErrInteractionClient, RequireConsent: true, AllowRememberConsent: true}
	scopes := []*validators_models.ParsedScopeValue{{RawValue: storeErrInteractionScope, ParsedName: storeErrInteractionScope}}
	subject := principalWithSubject(storeErrInteractionSubject)
	cases := []struct {
		name   string
		fail   storeerrecho.Failing
		run    func(ConsentService) error
		want   string
		method string
	}{
		{"RequiresConsent", storeerrecho.All, func(s ConsentService) error {
			_, err := s.RequiresConsent(context.Background(), subject, client, scopes)
			return err
		}, "read user consent: *storeerrecho.Error", "GetUserConsent"},
		{"UpdateConsent store", storeerrecho.All, func(s ConsentService) error {
			return s.UpdateConsent(context.Background(), subject, client, scopes)
		}, "update consent: store user consent: *storeerrecho.Error", "StoreUserConsent"},
		{"UpdateConsent remove", storeerrecho.All, func(s ConsentService) error {
			return s.UpdateConsent(context.Background(), subject, client, nil)
		}, "update consent: remove user consent: *storeerrecho.Error", "RemoveUserConsent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := &storeerrecho.UserConsentStore{Fail: tc.fail}
			err := tc.run(NewConsentService(store, consentTestClock{now: consentTestNow}))
			if !store.Called(tc.method) {
				t.Fatalf("%s was not called", tc.method)
			}
			requireStoreErrRedactedTokens(t, err, "", tc.want, storeErrInteractionSubject, storeErrInteractionClient, storeErrInteractionScope)
		})
	}
}

func TestStoreErrRedactionInteractionInteractionService(t *testing.T) {
	t.Parallel()
	request := consentRequestWithParameters(url.Values{"client_id": {storeErrInteractionClient}})
	withSession := &messages.LogoutMessage{
		SubjectId: storeErrInteractionSubject,
		SessionId: storeErrInteractionSession,
		ClientIds: []string{storeErrInteractionClient},
	}
	cases := []struct {
		name string
		run  func() error
		want string
	}{
		{"GetLogoutContext read", func() error {
			service := &InteractionService{
				logout: &storeerrecho.MessageStore[messages.LogoutMessage]{Fail: storeerrecho.All},
			}
			_, err := service.GetLogoutContext(context.Background(), storeErrInteractionMessage)
			return err
		}, "read logout message: *storeerrecho.Error"},
		{"GetLogoutContext notification write", func() error {
			service := &InteractionService{
				logout:        fixedLogoutStore{message: withSession},
				clock:         fixedClock{},
				urls:          fixedServerUrls{base: "https://idp.example/"},
				notifications: &storeerrecho.MessageStore[contexts.LogoutNotificationContext]{Fail: storeerrecho.All},
			}
			_, err := service.GetLogoutContext(context.Background(), storeErrInteractionMessage)
			return err
		}, "write end-session notification: *storeerrecho.Error"},
		{"GetErrorContext", func() error {
			service := &InteractionService{
				errors: &storeerrecho.MessageStore[messages.ErrorMessage]{Fail: storeerrecho.All},
			}
			_, err := service.GetErrorContext(context.Background(), storeErrInteractionMessage)
			return err
		}, "read error message: *storeerrecho.Error"},
		{"GrantConsent", func() error {
			service := &InteractionService{
				consent:      NewConsentService(nil, nil),
				consentStore: &storeerrecho.ConsentMessageStore{Fail: storeerrecho.All},
			}
			return service.GrantConsent(context.Background(), request, &messages.ConsentResponse{ScopesValuesConsented: []string{storeErrInteractionScope}}, storeErrInteractionSubject)
		}, "write consent answer: *storeerrecho.Error"},
		{"DenyAuthorization", func() error {
			service := &InteractionService{
				consent:      NewConsentService(nil, nil),
				consentStore: &storeerrecho.ConsentMessageStore{Fail: storeerrecho.All},
			}
			return service.DenyAuthorization(context.Background(), request, storeErrInteractionSubject)
		}, "write consent answer: *storeerrecho.Error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requireStoreErrRedactedTokens(t, tc.run(), "", tc.want,
				storeErrInteractionSubject, storeErrInteractionClient, storeErrInteractionSession,
				storeErrInteractionMessage, storeErrInteractionScope)
		})
	}
}

func TestStoreErrRedactionInteractionOidcReturnUrlParser(t *testing.T) {
	t.Parallel()
	logger, logs := storeErrRedactionTokensLogger()
	store := &storeerrecho.AuthorizationParametersMessageStore{Fail: storeerrecho.All}
	parser := NewOidcReturnUrlParser(config_options.NewWicketOptions(), &recordingAuthorizeValidator{}, userOnlySession{}, fixedServerUrls{base: returnUrlTestOrigin}, logger, store)
	returnUrl := returnUrlCallbackQuery + "&" + wicket.AuthorizationParamsStoreMessageStoreIdParameterName + "=" + storeErrInteractionStoreKey
	request, err := parser.Parse(context.Background(), returnUrl)
	if request != nil {
		t.Fatalf("request %+v returned for a failed store call", request)
	}
	if !store.Called("Read") {
		t.Fatal("the message store was not read")
	}
	requireStoreErrRedactedTokens(t, err, logs.String(), "read authorization parameters message: *storeerrecho.Error", storeErrInteractionStoreKey)
}
