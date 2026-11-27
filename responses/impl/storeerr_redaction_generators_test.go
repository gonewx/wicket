// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// generatorsRedactionLog returns a logger recording every level into buf.
func generatorsRedactionLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// assertGeneratorsRedacted checks a store failure returned by a generator:
// it unwraps to the echo error, and neither its text nor the log carries the
// echo marker or a secret.
func assertGeneratorsRedacted(t *testing.T, err error, logs *bytes.Buffer, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want the redacted store failure")
	}
	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error %v does not unwrap to the echo store error", err)
	}
	if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
		t.Fatalf("error carries %q: %v", leaks, err)
	}
	if leaks := storeerrecho.Leaks(logs.String(), secrets...); len(leaks) > 0 {
		t.Fatalf("log carries %q: %s", leaks, logs.String())
	}
}

type generatorsRedactionHandles struct{ handle string }

func (h generatorsRedactionHandles) Generate() (string, error) { return h.handle, nil }

func TestStoreErrRedactionAuthorizeResponseGenerator(t *testing.T) {
	t.Parallel()

	const (
		handle    = "code-handle-secret-19f"
		sessionID = "session-id-secret-c40"
		nonce     = "nonce-secret-77d"
		redirect  = "https://client.example/cb-secret-2e"
	)
	for _, grantType := range []string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeHybrid} {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()

			logger, logs := generatorsRedactionLog()
			store := &storeerrecho.AuthorizationCodeStore{Fail: storeerrecho.Only("StoreAuthorizationCode")}
			generator := NewAuthorizeResponseGenerator(config_options.NewWicketOptions(), cibaResponseClock{}, nil, nil, store, generatorsRedactionHandles{handle: handle}, logger)
			client := storage_models.NewClient()
			client.ClientId = "client"
			request := &validators_models.ValidatedAuthorizeRequest{
				ValidatedRequest: &validators_models.ValidatedRequest{
					Client:             client,
					Subject:            claims.NewClaimsPrincipal(),
					SessionId:          sessionID,
					ValidatedResources: validators_models.NewResourceValidationResult(),
				},
				GrantType:   grantType,
				RedirectUri: redirect,
				Nonce:       nonce,
			}

			_, err := generator.Create(context.Background(), request)

			if len(store.Failed()) == 0 {
				t.Fatal("StoreAuthorizationCode did not fail")
			}
			assertGeneratorsRedacted(t, err, logs, handle, sessionID, nonce, redirect)
		})
	}
}

func TestStoreErrRedactionDiscoveryResponseGenerator(t *testing.T) {
	t.Parallel()

	logger, logs := generatorsRedactionLog()
	store := &storeerrecho.ResourceStore{Fail: storeerrecho.All}
	options := newDiscoveryTestOptions()
	options.Discovery.ShowIdentityScopes = true
	generator := NewDiscoveryResponseGenerator(
		options,
		validators_impl.NewExtensionGrantValidator(nil, logger),
		cibaDiscoveryKeys{},
		validators_impl.NewNotSupportedResourceOwnerPasswordValidator(logger),
		store,
		validators_impl.NewSecretParser(nil, logger),
		logger,
	)

	_, err := generator.CreateDiscoveryDocument(context.Background(), "https://wicket.test", "https://wicket.test")

	if !store.Called("GetAllEnabledResources") {
		t.Fatal("GetAllEnabledResources was not called")
	}
	assertGeneratorsRedacted(t, err, logs)
}

func TestStoreErrRedactionTokenResponseGenerator(t *testing.T) {
	t.Parallel()

	const requestID = "auth-req-id-secret-b95"
	logger, logs := generatorsRedactionLog()
	client := storage_models.NewClient()
	client.ClientId = "client"
	state := &storage_models.BackchannelAuthenticationRequest{
		RequestId:       requestID,
		ClientId:        client.ClientId,
		RequestedScopes: []string{wicket.StandardScopesOpenId},
		Status:          storage_models.BackchannelAuthenticationRequestStatusApproved,
		ExpirationTime:  time.Now().Add(time.Minute),
	}
	validated := validators_models.NewValidatedTokenRequest()
	validated.SetClient(client, nil, "")
	validated.GrantType = wicket.GrantTypeBackchannelAuthentication
	validated.BackchannelAuthenticationRequest = state
	validated.ValidatedResources = validators_models.NewResourceValidationResult()
	store := &storeerrecho.BackchannelAuthenticationRequestStore{Fail: storeerrecho.Only("UpdateBackchannelAuthenticationRequest")}
	generator := NewTokenResponseGeneratorWithBackchannelRequests(
		cibaResponseClock{},
		cibaTokenService{},
		cibaRefreshTokenService{},
		validators_impl.NewScopeParser(),
		nil,
		nil,
		store,
		logger,
	)

	_, err := generator.Handle(context.Background(), validators_models.NewTokenRequestValidationResult(validated))

	if len(store.Failed()) == 0 {
		t.Fatal("UpdateBackchannelAuthenticationRequest did not fail")
	}
	assertGeneratorsRedacted(t, err, logs, requestID)
}
