// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	core_models "github.com/gonewx/wicket/models"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// storeErrRedactionTokensLogger returns a debug level text logger writing into the
// returned buffer.
func storeErrRedactionTokensLogger() (*slog.Logger, *bytes.Buffer) {
	var buffer bytes.Buffer
	return slog.New(slog.NewTextHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug})), &buffer
}

// requireStoreErrRedactedTokens checks that err reaches the echo store error,
// that neither err nor logs carries the echo marker, one of secrets or a
// long argument the echo store was given, that a logged errorType names the
// echo store error, and, when want is set, that err reads want.
func requireStoreErrRedactedTokens(t *testing.T, err error, logs string, want string, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error for a failed store call")
	}
	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("errors.Is does not reach the echo store error: %v", err)
	}
	var echoed *storeerrecho.Error
	if !errors.As(err, &echoed) {
		t.Fatalf("errors.As does not reach the echo store error: %v", err)
	}
	for _, arg := range echoed.Args {
		// Short arguments (versions, empty values) would match by chance.
		if len(arg) >= 8 {
			secrets = append(secrets, arg)
		}
	}
	if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
		t.Fatalf("error %q carries %q", err.Error(), leaks)
	}
	requireStoreErrLogRedactedTokens(t, logs, secrets...)
	if want != "" && err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

// requireStoreErrLogRedactedTokens checks that logs carries neither the echo marker
// nor one of secrets, and that a logged errorType names the echo store error.
func requireStoreErrLogRedactedTokens(t *testing.T, logs string, secrets ...string) {
	t.Helper()
	if leaks := storeerrecho.Leaks(logs, secrets...); len(leaks) > 0 {
		t.Fatalf("log carries %q:\n%s", leaks, logs)
	}
	if strings.Contains(logs, "errorType=") && !strings.Contains(logs, "errorType=*storeerrecho.Error") {
		t.Fatalf("log names another error type:\n%s", logs)
	}
}

// storeErrTokensFailingOnCall fails method on its nth call only (counting from 1).
func storeErrTokensFailingOnCall(method string, nth int) storeerrecho.Failing {
	var mu sync.Mutex
	calls := 0
	return func(name string) bool {
		if name != method {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		return calls == nth
	}
}

func TestStoreErrRedactionTokensRefreshTokenService(t *testing.T) {
	t.Parallel()
	const handle = "handle-storeerr-redaction-0123456789"
	oneTime := consumptionClient("client-storeerr-one", wicket.TokenUsageOneTimeOnly)
	reuse := consumptionClient("client-storeerr-reuse", wicket.TokenUsageReUse)

	// service returns a service over an echo store whose Inner holds a
	// refresh token of client under handle; fail is set on the echo store
	// once validation has read the token.
	service := func(t *testing.T, client *storage_models.Client) (*storeerrecho.RefreshTokenStore, *RefreshTokenService, *bytes.Buffer) {
		t.Helper()
		inner := newRotationStore()
		issueRefreshToken(t, inner, handle, client)
		store := &storeerrecho.RefreshTokenStore{Inner: inner}
		logger, logs := storeErrRedactionTokensLogger()
		service := NewRefreshTokenService(store, NewHandleGenerationService())
		service.SetConsumption(services.RefreshTokenMarkedOnRedemption, consumptionClock{}, logger)
		return store, service, logs
	}
	// update validates handle and updates it under fail.
	update := func(t *testing.T, store *storeerrecho.RefreshTokenStore, service *RefreshTokenService, client *storage_models.Client, fail storeerrecho.Failing) error {
		t.Helper()
		result := service.ValidateRefreshToken(holderContext, handle, client)
		if result.Error != nil {
			t.Fatalf("validate: %v", result.Error)
		}
		store.Fail = fail
		_, err := service.UpdateRefreshToken(holderContext, &responses_models.RefreshTokenUpdateRequest{
			Handle:       handle,
			Client:       client,
			RefreshToken: result.RefreshToken,
			AccessToken:  &storage_models.Token{ClientId: client.ClientId, Lifetime: 600},
		})
		return err
	}

	cases := []struct {
		name string
		run  func(t *testing.T) (error, string, string)
	}{
		{"CreateRefreshToken", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			store.Fail = storeerrecho.Only("StoreRefreshToken")
			_, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{Client: oneTime})
			return err, logs.String(), refreshTokenCreateFailureMessage
		}},
		{"ValidateRefreshToken read", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			store.Fail = storeerrecho.Only("GetRefreshToken")
			return service.ValidateRefreshToken(holderContext, handle, oneTime).Error, logs.String(), refreshTokenReadFailureMessage
		}},
		{"ValidateRefreshToken replay revocation read", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			if err := update(t, store, service, oneTime, nil); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			// The replayed token is read first, its successor second.
			store.Fail = storeErrTokensFailingOnCall("GetRefreshToken", 2)
			return service.ValidateRefreshToken(holderContext, handle, oneTime).Error, logs.String(), refreshTokenRevokeFailureMessage
		}},
		{"ValidateRefreshToken replay revocation update", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			if err := update(t, store, service, oneTime, nil); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			store.Fail = storeerrecho.Only("UpdateRefreshToken")
			return service.ValidateRefreshToken(holderContext, handle, oneTime).Error, logs.String(), refreshTokenRevokeFailureMessage
		}},
		{"UpdateRefreshToken in place", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, reuse)
			err := update(t, store, service, reuse, storeerrecho.Only("UpdateRefreshToken"))
			return err, logs.String(), refreshTokenUpdateFailureMessage
		}},
		{"UpdateRefreshToken store successor", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			err := update(t, store, service, oneTime, storeerrecho.Only("StoreRefreshToken"))
			return err, logs.String(), refreshTokenStoreSuccessorFailureMessage
		}},
		{"UpdateRefreshToken consume redeemed", func(t *testing.T) (error, string, string) {
			store, service, logs := service(t, oneTime)
			err := update(t, store, service, oneTime, storeerrecho.Only("UpdateRefreshToken", "RemoveRefreshToken"))
			return err, logs.String(), refreshTokenConsumeRedeemedFailureMessage
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err, logs, want := tc.run(t)
			requireStoreErrRedactedTokens(t, err, logs, want, handle)
			if !strings.Contains(logs, "Refresh token store failed") {
				t.Fatalf("the failure was not logged:\n%s", logs)
			}
		})
	}
}

func TestStoreErrRedactionTokensTokenService(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]storeerrecho.Failing{"store failure": storeerrecho.All} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := &storeerrecho.ReferenceTokenStore{Fail: fail}
			logger, logs := storeErrRedactionTokensLogger()
			service := newReferenceTokenService(store, &capturingTokenCreation{}, logger)
			result, err := service.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))
			if result != "" {
				t.Fatalf("handle %q returned for a failed store call", result)
			}
			requireStoreErrRedactedTokens(t, err, logs.String(), referenceTokenStoreFailureMessage)
			if !strings.Contains(logs.String(), "Reference token could not be stored") {
				t.Fatalf("the failure was not logged:\n%s", logs)
			}
		})
	}
}

func TestStoreErrRedactionTokensKeyMaterialService(t *testing.T) {
	t.Parallel()
	failingSigning := func() []storage.SigningCredentialStore {
		return []storage.SigningCredentialStore{&storeerrecho.SigningCredentialStore{Fail: storeerrecho.All}}
	}
	cases := []struct {
		name string
		run  func(t *testing.T, logger *slog.Logger) error
	}{
		{"GetSigningCredentials", func(t *testing.T, logger *slog.Logger) error {
			_, err := NewKeyMaterialService(failingSigning(), nil, nil, logger).GetSigningCredentials(context.Background(), nil)
			return err
		}},
		{"GetAllSigningCredentials", func(t *testing.T, logger *slog.Logger) error {
			_, err := NewKeyMaterialService(failingSigning(), nil, nil, logger).GetAllSigningCredentials(context.Background())
			return err
		}},
		{"GetValidationKeys", func(t *testing.T, logger *slog.Logger) error {
			stores := []storage.ValidationKeysStore{&storeerrecho.ValidationKeysStore{Fail: storeerrecho.All}}
			_, err := NewKeyMaterialService(nil, stores, nil, logger).GetValidationKeys(context.Background())
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, logs := storeErrRedactionTokensLogger()
			requireStoreErrRedactedTokens(t, tc.run(t, logger), logs.String(), "")
		})
	}

	// A failing store beside a surviving one is only logged.
	t.Run("GetValidationKeys isolated failure", func(t *testing.T) {
		t.Parallel()
		logger, logs := storeErrRedactionTokensLogger()
		good := &core_models.SecurityKeyInfo{SigningAlgorithm: "ES256", KeyId: "good"}
		stores := []storage.ValidationKeysStore{
			&storeerrecho.ValidationKeysStore{Fail: storeerrecho.All},
			fakeValidationStore{keys: []*core_models.SecurityKeyInfo{good}},
		}
		keys, err := NewKeyMaterialService(nil, stores, nil, logger).GetValidationKeys(context.Background())
		if err != nil || len(keys) != 1 {
			t.Fatalf("keys = %v, err = %v; want the surviving key", keys, err)
		}
		if !strings.Contains(logs.String(), "validation key store read failed") || !strings.Contains(logs.String(), "errorType=*storeerrecho.Error") {
			t.Fatalf("the failure was not logged with its type:\n%s", logs)
		}
		requireStoreErrLogRedactedTokens(t, logs.String())
	})
}

func TestStoreErrRedactionTokensPersistedGrantService(t *testing.T) {
	t.Parallel()
	const subject = "subject-storeerr-0123"
	stores := []string{"user consents", "authorization codes", "device codes", "backchannel authentication requests", "refresh tokens", "reference tokens", "persisted grants"}
	for name, client := range map[string]string{"every client": "", "one client": "client-storeerr-0123"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logger, logs := storeErrRedactionTokensLogger()
			err := NewPersistedGrantService(
				&storeerrecho.AuthorizationCodeStore{Fail: storeerrecho.All},
				&storeerrecho.DeviceFlowStore{Fail: storeerrecho.All},
				&storeerrecho.BackchannelAuthenticationRequestStore{Fail: storeerrecho.All},
				&storeerrecho.RefreshTokenStore{Fail: storeerrecho.All},
				&storeerrecho.ReferenceTokenStore{Fail: storeerrecho.All},
				&storeerrecho.UserConsentStore{Fail: storeerrecho.All},
				&storeerrecho.PersistedGrantStore{Fail: storeerrecho.All},
				logger,
			).RemoveAllGrantsAsync(context.Background(), subject, client, "")

			var lines, failures []string
			for _, store := range stores {
				lines = append(lines, store+": *storeerrecho.Error")
				failures = append(failures, store+" (*storeerrecho.Error)")
			}
			// The log names the subject and the client itself, the error does not.
			secrets := []string{subject}
			if client != "" {
				secrets = append(secrets, client)
			}
			requireStoreErrRedactedTokens(t, err, "", strings.Join(lines, "\n"), secrets...)
			requireStoreErrLogRedactedTokens(t, logs.String())
			if want := `failures="` + strings.Join(failures, ", ") + `"`; !strings.Contains(logs.String(), want) {
				t.Fatalf("log lacks %s:\n%s", want, logs)
			}
		})
	}
}
