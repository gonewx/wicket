// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// storeErrRedactionLog returns a logger recording every level into buf.
func storeErrRedactionLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// assertStoreErrRedacted fails the test when text carries the echo marker or
// any of secrets.
func assertStoreErrRedacted(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	if leaks := storeerrecho.Leaks(text, secrets...); len(leaks) > 0 {
		t.Fatalf("%s carries %q: %s", what, leaks, text)
	}
}

// assertStoreErrReturned checks a returned store failure: it unwraps to the
// echo error and its text carries neither the marker nor a secret.
func assertStoreErrReturned(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want the redacted store failure")
	}
	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error %v does not unwrap to the echo store error", err)
	}
	assertStoreErrRedacted(t, "error", err.Error(), secrets...)
}

type storeErrRedactionSecretParser struct{ id string }

func (p storeErrRedactionSecretParser) Parse(*http.Request) (*models.ParsedSecret, error) {
	return &models.ParsedSecret{Id: p.id, Credential: "secret-credential"}, nil
}

func (storeErrRedactionSecretParser) GetAvailableAuthenticationMethods() []string { return nil }

type storeErrRedactionFailingNotifications struct{}

func (storeErrRedactionFailingNotifications) Notify(context.Context, *storage_models.BackchannelAuthenticationRequest) error {
	return errors.New("notification refused")
}

func TestStoreErrRedactionApiSecretValidator(t *testing.T) {
	t.Parallel()

	const apiName = "api-secret-name-7d1"
	logger, logs := storeErrRedactionLog()
	store := &storeerrecho.ResourceStore{Fail: storeerrecho.All}
	validator := NewApiSecretValidator(store, storeErrRedactionSecretParser{id: apiName}, nil, logger)

	result := validator.Validate(httptest.NewRequest(http.MethodPost, "/connect/introspect", nil))

	if !store.Called("FindApiResourcesByName") {
		t.Fatal("FindApiResourcesByName was not called")
	}
	if result == nil || result.Error == nil {
		t.Fatalf("result = %+v, want a failure", result)
	}
	assertStoreErrRedacted(t, "result error", result.Error.Error(), apiName)
	assertStoreErrRedacted(t, "log", logs.String(), apiName)
}

func TestStoreErrRedactionBackchannelAuthenticationRequestValidator(t *testing.T) {
	t.Parallel()

	const (
		loginHint         = "login-hint-secret-31c"
		notificationToken = "notification-token-secret-8e2"
		bindingMessage    = "binding-secret-5a"
	)
	tests := []struct {
		name      string
		store     storeerrecho.Failing
		resources bool
		ping      bool
		failed    string
	}{
		{name: "store request fails", store: storeerrecho.Only("StoreBackchannelAuthenticationRequest"), failed: "BackchannelAuthenticationRequestStore.StoreBackchannelAuthenticationRequest"},
		{name: "removal after failed ping fails", store: storeerrecho.Only("RemoveBackchannelAuthenticationRequest"), ping: true, failed: "BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequest"},
		{name: "resource store fails", resources: true, failed: "ResourceStore.FindResourcesByScope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPoll, wicket.BackchannelTokenDeliveryModesPing}
			inner := memory.NewMemoryBackchannelAuthenticationRequestStore()
			validator := newCIBARequestValidator(t, options, inner)
			requests := &storeerrecho.BackchannelAuthenticationRequestStore{Inner: inner, Fail: tt.store}
			validator.store = requests
			var resources *storeerrecho.ResourceStore
			if tt.resources {
				resources = &storeerrecho.ResourceStore{Fail: storeerrecho.All}
				validator.resources = NewResourceValidator(resources, NewScopeParser(), nil)
			}
			validator.notifications = storeErrRedactionFailingNotifications{}
			logger, logs := storeErrRedactionLog()
			validator.logger = logger
			client := newCIBAClient(t)
			if tt.ping {
				client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
				client.ClientNotificationEndpoint = "https://client.example/ciba"
			}

			result := validator.Validate(context.Background(), url.Values{
				wicket.BackchannelAuthenticationRequestScope:                   {"openid api"},
				wicket.BackchannelAuthenticationRequestLoginHint:               {loginHint},
				wicket.BackchannelAuthenticationRequestBindingMessage:          {bindingMessage},
				wicket.BackchannelAuthenticationRequestClientNotificationToken: {notificationToken},
			}, client)

			failed := requests.Failed()
			if resources != nil {
				failed = resources.Failed()
			}
			if len(failed) == 0 {
				t.Fatalf("no store method failed, want %s", tt.failed)
			}
			if !errors.Is(result.Error, wicket.AuthorizeErrorsServerError) {
				t.Fatalf("error = %v, want %v", result.Error, wicket.AuthorizeErrorsServerError)
			}
			assertStoreErrRedacted(t, "error", result.Error.Error()+" "+result.Description, loginHint, notificationToken, bindingMessage)
			record := logs.String()
			assertStoreErrRedacted(t, "log", record, loginHint, notificationToken, bindingMessage)
			if !bytes.Contains(logs.Bytes(), []byte("errorType=*storeerrecho.Error")) {
				t.Fatalf("log = %q, want errorType of the store error", record)
			}
		})
	}
}

func TestStoreErrRedactionBackchannelAuthenticationRequestIdValidator(t *testing.T) {
	t.Parallel()

	const requestID = "auth-req-id-secret-4f0"
	now := time.Date(2026, 7, 8, 8, 0, 0, 0, time.UTC)
	for _, method := range []string{"FindBackchannelAuthenticationRequest", "UpdateBackchannelAuthenticationRequest"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			clock := &cibaTestClock{now: now}
			inner := memory.NewMemoryBackchannelAuthenticationRequestStore()
			if err := inner.StoreBackchannelAuthenticationRequest(context.Background(), requestID, &storage_models.BackchannelAuthenticationRequest{
				RequestId:      requestID,
				ClientId:       "client",
				Status:         storage_models.BackchannelAuthenticationRequestStatusPending,
				ExpirationTime: now.Add(time.Minute),
				PollInterval:   5,
			}); err != nil {
				t.Fatalf("store request: %v", err)
			}
			store := &storeerrecho.BackchannelAuthenticationRequestStore{Inner: inner, Fail: storeerrecho.Only(method)}
			validator := NewBackchannelAuthenticationRequestIdValidator(store, services_impl.NewBackchannelAuthenticationThrottlingService(options, clock), clock)
			request := validators_models.NewValidatedTokenRequest()
			request.SetClient(newCIBAClient(t), nil, "")

			err := validator.Validate(context.Background(), &validators_models.BackchannelAuthenticationRequestIdValidationContext{RequestId: requestID, Request: request})

			if len(store.Failed()) == 0 {
				t.Fatalf("%s did not fail", method)
			}
			assertStoreErrReturned(t, err, requestID)
		})
	}
}

func TestStoreErrRedactionEndSessionRequestValidator(t *testing.T) {
	t.Parallel()

	const endSessionID = "end-session-id-secret-9b3"
	logger, logs := storeErrRedactionLog()
	store := &storeerrecho.MessageStore[contexts.LogoutNotificationContext]{Fail: storeerrecho.All}
	validator := &EndSessionRequestValidator{logger: logger, EndSessionMessageStore: store}

	result, err := validator.ValidateCallback(context.Background(), url.Values{wicket.UIConstantsDefaultRoutePathParamsEndSessionCallback: {endSessionID}})

	if !store.Called("Read") {
		t.Fatal("Read was not called")
	}
	if err != nil {
		t.Fatalf("error = %v, want nil", err)
	}
	if result == nil || result.Error == nil {
		t.Fatalf("result = %+v, want a failure", result)
	}
	assertStoreErrRedacted(t, "result error", result.Error.Error(), endSessionID)
	assertStoreErrRedacted(t, "log", logs.String(), endSessionID)
}

func TestStoreErrRedactionResourceValidator(t *testing.T) {
	t.Parallel()

	const (
		scope    = "scope-secret-62a"
		resource = "https://resource-secret-0c1.example"
	)
	apiScope := storage_models.NewApiScope()
	apiScope.Name = scope
	inner, err := memory.NewMemoryResourcesStore(nil, nil, []*storage_models.ApiScope{apiScope})
	if err != nil {
		t.Fatalf("resource store: %v", err)
	}
	for _, method := range []string{"FindResourcesByScope", "FindApiResourcesByName"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			logger, logs := storeErrRedactionLog()
			store := &storeerrecho.ResourceStore{Inner: inner, Fail: storeerrecho.Only(method)}
			validator := NewResourceValidator(store, NewScopeParser(), logger)
			client := storage_models.NewClient()
			client.ClientId = "client"
			client.AllowedScopes = []string{scope}

			_, err := validator.ValidateRequestedResources(context.Background(), &validators_models.ResourceValidationRequest{
				Client:       client,
				Scopes:       []string{scope},
				ResourceGaps: []string{resource},
			})

			if len(store.Failed()) == 0 {
				t.Fatalf("%s did not fail", method)
			}
			assertStoreErrReturned(t, err, scope, resource)
			assertStoreErrRedacted(t, "log", logs.String(), scope, resource)
		})
	}
}

func TestStoreErrRedactionTokenValidator(t *testing.T) {
	t.Parallel()

	const handle = "reference-handle-secret-a77"
	logger, logs := storeErrRedactionLog()
	store := &storeerrecho.ReferenceTokenStore{Fail: storeerrecho.All}
	validator := createTokenValidator(withTokenValidatorStore(store))
	validator.logger = logger

	result, err := validator.ValidateAccessToken(context.Background(), handle, "")

	if !store.Called("GetReferenceToken") {
		t.Fatal("GetReferenceToken was not called")
	}
	if result != nil {
		t.Fatalf("result = %+v, want nil", result)
	}
	assertStoreErrReturned(t, err, handle)
	assertStoreErrRedacted(t, "log", logs.String(), handle)
	if !bytes.Contains(logs.Bytes(), []byte("errorType=*storeerrecho.Error")) {
		t.Fatalf("log = %q, want errorType of the store error", logs.String())
	}
}

func TestStoreErrRedactionTokenRequestValidator(t *testing.T) {
	t.Parallel()

	const codeHandle = "token-request-code-handle-4e2"
	cases := []struct {
		name       string
		clientId   string
		parameters url.Values
		failing    string
		want       string
		secrets    []string
	}{
		{
			name:       "authorization code store",
			clientId:   "codeclient",
			parameters: url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypeAuthorizationCode}, wicket.TokenRequestCode: {codeHandle}, wicket.TokenRequestRedirectUri: {"https://server/cb"}},
			failing:    "TakeAuthorizationCode",
			want:       "take authorization code: *storeerrecho.Error",
			secrets:    []string{codeHandle},
		},
		{
			name:       "client credentials default scopes",
			clientId:   "client",
			parameters: url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypeClientCredentials}},
			failing:    "FindApiScopesByName",
			want:       "find api scopes by name: *storeerrecho.Error",
			secrets:    []string{"scope1"},
		},
		{
			name:       "password default scopes",
			clientId:   "roclient",
			parameters: url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypePassword}, wicket.TokenRequestUserName: {"bob"}, wicket.TokenRequestPassword: {"bob"}},
			failing:    "FindResourcesByScope",
			want:       "find resources by scope: *storeerrecho.Error",
			secrets:    []string{"openid"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			logger, logs := storeErrRedactionLog()
			f := newTokenGrantFixture(t)
			f.validator.Logger = logger
			codes := &storeerrecho.AuthorizationCodeStore{Inner: f.validator.AuthorizationCodeStore, Fail: storeerrecho.Only("TakeAuthorizationCode")}
			resources := &storeerrecho.ResourceStore{Inner: f.validator.ResourceStore, Fail: storeerrecho.Only("FindApiScopesByName", "FindResourcesByScope")}
			f.validator.AuthorizationCodeStore = codes
			f.validator.ResourceStore = resources

			_, err := f.validator.ValidateRequest(context.Background(), tc.parameters, grantTestSecretResult(t, tc.clientId))

			if !codes.Called(tc.failing) && !resources.Called(tc.failing) {
				t.Fatalf("%s was not called; logs: %s", tc.failing, logs.String())
			}
			assertStoreErrReturned(t, err, tc.secrets...)
			if got := err.Error(); got != tc.want {
				t.Errorf("error = %q, want %q", got, tc.want)
			}
			assertStoreErrRedacted(t, "log", logs.String(), tc.secrets...)
			if !strings.Contains(logs.String(), "errorType=*storeerrecho.Error") {
				t.Errorf("log lacks errorType=*storeerrecho.Error: %s", logs.String())
			}
		})
	}
}

// TestStoreErrRedactionTokenValidatorValidationKeys drives the validation key
// read of a JWT through a failing echo validation key store: the record of
// the failure names the store error's type only.
func TestStoreErrRedactionTokenValidatorValidationKeys(t *testing.T) {
	t.Parallel()

	logger, logs := storeErrRedactionLog()
	store := &storeerrecho.ValidationKeysStore{Fail: storeerrecho.All}
	keys := services_impl.NewKeyMaterialService(nil, []storage.ValidationKeysStore{store}, nil, nil)
	validator := createTokenValidator(withTokenValidatorKeys(keys))
	validator.logger = logger

	_, err := validator.ValidateAccessToken(context.Background(), "header.payload.signature", "")

	if !store.Called("GetValidationKeys") {
		t.Fatal("GetValidationKeys was not called")
	}
	assertStoreErrReturned(t, err)
	if got, want := err.Error(), "read validation keys: *storeerrecho.Error"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	assertStoreErrRedacted(t, "log", logs.String())
	assertErrorTypeLogged(t, logs.String(), "Error getting validation keys", "*storeerrecho.Error")
}

// storeErrRedactionDeviceCodeValidator is a host device code validator whose
// error holds a redacted echo store error under its own wrapping.
type storeErrRedactionDeviceCodeValidator struct{}

func (storeErrRedactionDeviceCodeValidator) Validate(_ context.Context, validation *validators_models.DeviceCodeValidationContext) error {
	failure := &storeerrecho.Error{Method: "DeviceFlowStore.TakeByDeviceCode", Args: []string{validation.DeviceCode}}
	return fmt.Errorf("host device code validator: %w", storeerr.Wrap("take device authorization by device code", failure))
}

// TestStoreErrRedactionTokenRequestDeviceCode logs a device code validation
// failure holding a redacted store error by the store error's type only.
func TestStoreErrRedactionTokenRequestDeviceCode(t *testing.T) {
	t.Parallel()

	const deviceCode = "device-code-secret-5f0"
	logger, logs := storeErrRedactionLog()
	f := newTokenGrantFixture(t, withGrantDeviceCodeValidator(storeErrRedactionDeviceCodeValidator{}))
	f.validator.Logger = logger

	_, err := f.validator.ValidateRequest(context.Background(), url.Values{
		wicket.TokenRequestGrantType:  {wicket.GrantTypeDeviceCode},
		wicket.TokenRequestDeviceCode: {deviceCode},
	}, grantTestSecretResult(t, "device_flow"))

	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error = %v, want the device code validator's failure", err)
	}
	assertStoreErrRedacted(t, "log", logs.String(), deviceCode)
	assertErrorTypeLogged(t, logs.String(), "Device code validation failed", "*storeerrecho.Error")
}
