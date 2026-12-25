// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/gonewx/wicket/validators"
	validators_mock "github.com/gonewx/wicket/validators/mock"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	resourceStoreFailureText = "resource store connection refused: secret-dsn"
	resourceWrapText         = "resource wrap detail: secret-wrap"
)

// resourceSiteOutcome is what one resource validation call site answered.
type resourceSiteOutcome struct {
	resultErr   error
	description string
	returned    error
}

// resourceSite drives one ResourceValidator call site with the given
// resource validator and logger.
type resourceSite struct {
	clientId string
	// invalidTarget and invalidScope are the protocol errors the call site
	// answers for the invalid_target and invalid_scope sentinels.
	invalidTarget error
	invalidScope  error
	// serverError is the result error of a store failure; nil means the call
	// site reports it through its returned error instead.
	serverError error
	run         func(t *testing.T, resources validators.ResourceValidator, logger *slog.Logger) resourceSiteOutcome
}

func tokenSite(clientId string, invalidTarget, invalidScope error, options []tokenGrantOption, parameters func(t *testing.T, f *tokenGrantFixture) url.Values) resourceSite {
	return resourceSite{
		clientId:      clientId,
		invalidTarget: invalidTarget,
		invalidScope:  invalidScope,
		run: func(t *testing.T, resources validators.ResourceValidator, logger *slog.Logger) resourceSiteOutcome {
			f := newTokenGrantFixture(t, append(options, withGrantResourceValidator(resources))...)
			f.validator.Logger = logger
			result, err := f.validator.ValidateRequest(context.Background(), parameters(t, f), grantTestSecretResult(t, clientId))
			outcome := resourceSiteOutcome{returned: err}
			if result != nil {
				outcome.resultErr = result.Error
				outcome.description = result.Description
			}
			return outcome
		},
	}
}

func authorizedDeviceCodes() validators.DeviceCodeValidator {
	deviceCodes := validators_mock.NewTestDeviceCodeValidator(false)
	deviceCodes.DeviceCodeResult.ClientId = "device_flow"
	deviceCodes.DeviceCodeResult.IsAuthorized = true
	deviceCodes.DeviceCodeResult.Subject = grantTestSubject("818727")
	deviceCodes.DeviceCodeResult.AuthorizedScopes = []string{"openid", "profile", "resource"}
	deviceCodes.DeviceCodeResult.CreationTime = grantValidationTestNow
	deviceCodes.DeviceCodeResult.Lifetime = 300
	return deviceCodes
}

func resourceValidationSites() map[string]resourceSite {
	return map[string]resourceSite{
		"device authorization": {
			clientId:      "device_flow",
			invalidTarget: wicket.AuthorizeErrorsInvalidTarget,
			invalidScope:  wicket.AuthorizeErrorsInvalidScope,
			serverError:   wicket.AuthorizeErrorsServerError,
			run: func(t *testing.T, resources validators.ResourceValidator, logger *slog.Logger) resourceSiteOutcome {
				client := storage_models.NewClient()
				client.ClientId = "device_flow"
				if err := client.SetAllowedGrantTypes(wicket.GrantTypesDeviceFlow); err != nil {
					t.Fatalf("set grant types: %v", err)
				}
				client.AllowedScopes = []string{"openid", "resource"}
				validator := NewDeviceAuthorizationRequestValidator(config_options.NewWicketOptions(), resources, logger)
				clientResult := validators_models.NewClientSecretValidationResult()
				clientResult.Client = client
				result := validator.ValidateRequest(context.Background(), url.Values{wicket.AuthorizeRequestScope: {"resource"}}, clientResult)
				return resourceSiteOutcome{resultErr: result.Error, description: result.Description}
			},
		},
		"CIBA backchannel authentication": {
			clientId:      "client",
			invalidTarget: wicket.TokenErrorsInvalidTarget,
			invalidScope:  wicket.TokenErrorsInvalidScope,
			serverError:   wicket.AuthorizeErrorsServerError,
			run: func(t *testing.T, resources validators.ResourceValidator, logger *slog.Logger) resourceSiteOutcome {
				validator := newCIBARequestValidator(t, config_options.NewWicketOptions(), memory.NewMemoryBackchannelAuthenticationRequestStore())
				validator.resources = resources
				validator.logger = logger
				result := validator.Validate(context.Background(), url.Values{
					wicket.BackchannelAuthenticationRequestScope:     {"openid api"},
					wicket.BackchannelAuthenticationRequestLoginHint: {"alice"},
				}, newCIBAClient(t))
				return resourceSiteOutcome{resultErr: result.Error, description: result.Description}
			},
		},
		"token authorization_code": tokenSite("codeclient", wicket.TokenErrorsInvalidTarget, wicket.TokenErrorsInvalidScope, nil, newGrantTestResourceCodeParameters),
		"token refresh_token":      tokenSite("roclient", wicket.TokenErrorsInvalidGrant, wicket.TokenErrorsInvalidGrant, nil, newGrantTestScopedRefreshParameters),
		"token device_code": tokenSite("device_flow", wicket.TokenErrorsInvalidGrant, wicket.TokenErrorsInvalidGrant,
			[]tokenGrantOption{withGrantDeviceCodeValidator(authorizedDeviceCodes())},
			func(*testing.T, *tokenGrantFixture) url.Values {
				return url.Values{
					wicket.TokenRequestGrantType:  {wicket.GrantTypeDeviceCode},
					wicket.TokenRequestDeviceCode: {"device"},
				}
			}),
		"token client_credentials": tokenSite("client", wicket.TokenErrorsInvalidTarget, wicket.TokenErrorsInvalidScope, nil,
			func(*testing.T, *tokenGrantFixture) url.Values {
				return url.Values{
					wicket.TokenRequestGrantType: {wicket.GrantTypeClientCredentials},
					wicket.TokenRequestScope:     {"resource"},
				}
			}),
		"token password": tokenSite("roclient", wicket.TokenErrorsInvalidTarget, wicket.TokenErrorsInvalidScope, nil,
			func(*testing.T, *tokenGrantFixture) url.Values {
				return url.Values{
					wicket.TokenRequestGrantType: {wicket.GrantTypePassword},
					wicket.TokenRequestScope:     {"resource"},
					wicket.TokenRequestUserName:  {"bob"},
					wicket.TokenRequestPassword:  {"bob"},
				}
			}),
		"token extension grant": tokenSite("customgrantclient", wicket.TokenErrorsInvalidTarget, wicket.TokenErrorsInvalidScope,
			[]tokenGrantOption{withGrantExtensionValidators(validators_mock.NewTestGrantValidator(false, ""))},
			func(*testing.T, *tokenGrantFixture) url.Values {
				return url.Values{
					wicket.TokenRequestGrantType: {"custom_grant"},
					wicket.TokenRequestScope:     {"resource"},
				}
			}),
		"token CIBA grant": {
			clientId:      "client",
			invalidTarget: wicket.TokenErrorsInvalidTarget,
			invalidScope:  wicket.TokenErrorsInvalidScope,
			run: func(t *testing.T, resources validators.ResourceValidator, logger *slog.Logger) resourceSiteOutcome {
				ctx := newResourceTokenValidatorContext(t)
				ctx.validator.ResourceValidator = resources
				ctx.validator.Logger = logger
				state := &storage_models.BackchannelAuthenticationRequest{
					RequestId:       "req",
					ClientId:        ctx.client.ClientId,
					Subject:         grantTestSubject("alice"),
					Status:          storage_models.BackchannelAuthenticationRequestStatusApproved,
					ExpirationTime:  ctx.clock.now.Add(time.Minute),
					RequestedScopes: []string{"orders.read"},
				}
				if err := ctx.backchannelRequests.StoreBackchannelAuthenticationRequest(context.Background(), state.RequestId, state); err != nil {
					t.Fatalf("store CIBA request: %v", err)
				}
				result, err := ctx.validator.ValidateRequest(context.Background(), url.Values{
					wicket.TokenRequestGrantType:               {wicket.GrantTypeBackchannelAuthentication},
					wicket.TokenRequestAuthenticationRequestId: {state.RequestId},
				}, &validators_models.ClientSecretValidationResult{Client: ctx.client})
				outcome := resourceSiteOutcome{returned: err}
				if result != nil {
					outcome.resultErr = result.Error
					outcome.description = result.Description
				}
				return outcome
			},
		},
	}
}

// TestResourceValidationStoreFailureTriage pins DW-443: at every resource
// validation call site of the device authorization, CIBA and token request
// validators only the invalid_target / invalid_scope sentinels (bare or
// wrapped) are protocol rejections, answered with the bare sentinel of the
// call site; any other error is a store failure, logged once with the client
// id and answered as a server error, never with its text.
func TestResourceValidationStoreFailureTriage(t *testing.T) {
	t.Parallel()

	storeFailure := errors.New(resourceStoreFailureText)
	errs := map[string]struct {
		err   error
		want  func(site resourceSite) error
		store bool
	}{
		"bare token invalid_target":         {err: wicket.TokenErrorsInvalidTarget, want: func(s resourceSite) error { return s.invalidTarget }},
		"bare authorize invalid_scope":      {err: wicket.AuthorizeErrorsInvalidScope, want: func(s resourceSite) error { return s.invalidScope }},
		"wrapped authorize invalid_target":  {err: fmt.Errorf("%s: %w", resourceWrapText, wicket.AuthorizeErrorsInvalidTarget), want: func(s resourceSite) error { return s.invalidTarget }},
		"wrapped token invalid_scope":       {err: fmt.Errorf("%s: %w", resourceWrapText, wicket.TokenErrorsInvalidScope), want: func(s resourceSite) error { return s.invalidScope }},
		"store failure":                     {err: storeFailure, store: true},
		"wrapped unrelated protocol error":  {err: fmt.Errorf("%s: %w", resourceStoreFailureText, wicket.TokenErrorsInvalidRequest), store: true},
		"wrapped unrelated authorize error": {err: fmt.Errorf("%s: %w", resourceStoreFailureText, wicket.AuthorizeErrorsInvalidRequest), store: true},
	}

	for siteName, site := range resourceValidationSites() {
		for errName, tc := range errs {
			t.Run(siteName+"/"+errName, func(t *testing.T) {
				t.Parallel()

				logger, logs := captureLogger()
				outcome := site.run(t, erroringResourceValidator{err: tc.err}, logger)
				record := logs.String()

				if !tc.store {
					want := tc.want(site)
					if outcome.returned != nil {
						t.Fatalf("returned error = %v, want a protocol result", outcome.returned)
					}
					if outcome.resultErr != want {
						t.Fatalf("result error = %v, want the bare sentinel %v", outcome.resultErr, want)
					}
					if outcome.description != "" {
						t.Fatalf("description = %q, want the call site's empty description", outcome.description)
					}
					if strings.Contains(record, resourceStoreFailureMessage) {
						t.Fatalf("log = %q, want no store failure record", record)
					}
					return
				}

				if site.serverError != nil {
					if outcome.returned != nil {
						t.Fatalf("returned error = %v, want a server error result", outcome.returned)
					}
					if outcome.resultErr != site.serverError {
						t.Fatalf("result error = %v, want %v", outcome.resultErr, site.serverError)
					}
					if outcome.description != "" {
						t.Fatalf("description = %q, want empty", outcome.description)
					}
				} else {
					if outcome.returned == nil {
						t.Fatalf("returned error = nil, result error = %v; want the store failure on the error channel", outcome.resultErr)
					}
					if !errors.Is(outcome.returned, tc.err) {
						t.Fatalf("returned error = %v, want it to wrap %v", outcome.returned, tc.err)
					}
					// DW-614: the returned text names only the error's type.
					if text := outcome.returned.Error(); strings.Contains(text, resourceStoreFailureText) || !strings.Contains(text, "resource store: ") {
						t.Fatalf("returned error = %q, want \"resource store: <type>\" without the store's text", text)
					}
					if outcome.resultErr != nil {
						t.Fatalf("result error = %v, want no protocol result", outcome.resultErr)
					}
				}
				// DW-614: the record names the Go type of the store error
				// under errorType, never its text.
				if strings.Count(record, resourceStoreFailureMessage) != 1 || !strings.Contains(record, "level=ERROR") ||
					!strings.Contains(record, "clientId="+site.clientId) || !strings.Contains(record, "errorType="+fmt.Sprintf("%T", tc.err)) ||
					strings.Contains(record, resourceStoreFailureText) {
					t.Fatalf("log = %q, want one error record with the store error type for client %s", record, site.clientId)
				}
			})
		}
	}
}

// TestResourceValidationSentinelsCarryNoWrapText checks that a wrapped
// sentinel never brings its wrapping text into the answer.
func TestResourceValidationSentinelsCarryNoWrapText(t *testing.T) {
	t.Parallel()

	for siteName, site := range resourceValidationSites() {
		t.Run(siteName, func(t *testing.T) {
			t.Parallel()

			logger, _ := captureLogger()
			outcome := site.run(t, erroringResourceValidator{err: fmt.Errorf("%s: %w", resourceWrapText, wicket.TokenErrorsInvalidTarget)}, logger)
			if outcome.resultErr == nil {
				t.Fatalf("result error = nil (returned %v), want a protocol error", outcome.returned)
			}
			if strings.Contains(outcome.resultErr.Error(), resourceWrapText) || strings.Contains(outcome.description, resourceWrapText) {
				t.Fatalf("answer carries the wrapping text: %v %q", outcome.resultErr, outcome.description)
			}
		})
	}
}

// defaultScopeFailingStore fails the lookups of the default scopes with err
// and records which of them were made.
type defaultScopeFailingStore struct {
	storage.ResourceStore
	err   error
	calls []string
}

func (s *defaultScopeFailingStore) FindResourcesByScope(context.Context, []string) (*storage_models.Resources, error) {
	s.calls = append(s.calls, "FindResourcesByScope")
	return nil, s.err
}

func (s *defaultScopeFailingStore) FindApiScopesByName(context.Context, []string) ([]*storage_models.ApiScope, error) {
	s.calls = append(s.calls, "FindApiScopesByName")
	return nil, s.err
}

// TestTokenDefaultScopeStoreFailure pins DW-503: without a scope parameter the
// token request validator looks the client's default scopes up in the
// resource store; every error of that lookup, protocol sentinels included, is
// a store failure, logged once and reported on the error channel.
func TestTokenDefaultScopeStoreFailure(t *testing.T) {
	t.Parallel()

	grants := map[string]struct {
		clientId   string
		lookup     string
		options    []tokenGrantOption
		parameters url.Values
	}{
		"client_credentials": {
			clientId:   "client",
			lookup:     "FindApiScopesByName",
			parameters: url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypeClientCredentials}},
		},
		"password": {
			clientId: "roclient",
			lookup:   "FindResourcesByScope",
			parameters: url.Values{
				wicket.TokenRequestGrantType: {wicket.GrantTypePassword},
				wicket.TokenRequestUserName:  {"bob"},
				wicket.TokenRequestPassword:  {"bob"},
			},
		},
		"extension grant": {
			clientId:   "customgrantclient",
			lookup:     "FindResourcesByScope",
			options:    []tokenGrantOption{withGrantExtensionValidators(validators_mock.NewTestGrantValidator(false, ""))},
			parameters: url.Values{wicket.TokenRequestGrantType: {"custom_grant"}},
		},
	}
	errs := map[string]error{
		"store failure":    errors.New(resourceStoreFailureText),
		"bare sentinel":    wicket.TokenErrorsInvalidScope,
		"wrapped sentinel": fmt.Errorf("%s: %w", resourceStoreFailureText, wicket.TokenErrorsInvalidScope),
	}

	for grantName, grant := range grants {
		for errName, storeErr := range errs {
			t.Run(grantName+"/"+errName, func(t *testing.T) {
				t.Parallel()

				f := newTokenGrantFixture(t, grant.options...)
				store := &defaultScopeFailingStore{ResourceStore: f.validator.ResourceStore, err: storeErr}
				f.validator.ResourceStore = store
				var logs bytes.Buffer
				f.validator.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

				result, err := f.validator.ValidateRequest(context.Background(), grant.parameters, grantTestSecretResult(t, grant.clientId))
				if result != nil {
					t.Fatalf("result error = %v, want no result", result.Error)
				}
				if !errors.Is(err, storeErr) {
					t.Fatalf("returned error = %v, want it to wrap %v", err, storeErr)
				}
				if len(store.calls) != 1 || store.calls[0] != grant.lookup {
					t.Fatalf("store lookups = %v, want one %s", store.calls, grant.lookup)
				}

				var failures []map[string]any
				for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
					var record map[string]any
					if err := json.Unmarshal([]byte(line), &record); err != nil {
						t.Fatalf("decode log record %q: %v", line, err)
					}
					if record[slog.MessageKey] == resourceStoreFailureMessage {
						failures = append(failures, record)
					}
				}
				if len(failures) != 1 {
					t.Fatalf("log = %q, want one store failure record", logs.String())
				}
				// time, level, msg and the two attributes.
				record := failures[0]
				// DW-614: the store error is named by its Go type only.
				if len(record) != 5 || record[slog.LevelKey] != "ERROR" || record["clientId"] != grant.clientId || record["errorType"] != fmt.Sprintf("%T", storeErr) {
					t.Fatalf("record = %v, want an error record with only clientId %s and the store error type", record, grant.clientId)
				}
				if strings.Contains(logs.String(), resourceStoreFailureText) || strings.Contains(err.Error(), resourceStoreFailureText) {
					t.Fatalf("store error text leaked: log %q, error %v", logs.String(), err)
				}
			})
		}
	}
}
