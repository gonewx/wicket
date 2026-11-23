// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	test_common "github.com/gonewx/wicket/test/common"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
	"github.com/stretchr/testify/require"
)

// recordingSecretValidator captures the secrets handed to it by the list validator.
type recordingSecretValidator struct {
	calls    int
	received []*storage_models.Secret
}

func (r *recordingSecretValidator) Validate(secrets []*storage_models.Secret, _ *models.ParsedSecret) (*validators_models.SecretValidationResult, error) {
	r.calls++
	r.received = secrets
	return &validators_models.SecretValidationResult{Success: false}, nil
}

func TestSecretValidatorFiltersExpiredSecrets(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

	secret := func(value string, expiration time.Time) *storage_models.Secret {
		s := storage_models.NewSecret()
		s.Value = value
		s.Description = value
		s.Expiration = expiration
		return s
	}

	cases := []struct {
		name    string
		secrets []*storage_models.Secret
		want    []string
	}{
		{"expired", []*storage_models.Secret{secret("expired", now.Add(-time.Second))}, []string{}},
		{"not expired", []*storage_models.Secret{secret("future", now.Add(time.Second))}, []string{"future"}},
		{"zero expiration", []*storage_models.Secret{secret("zero", time.Time{})}, []string{"zero"}},
		{"expiration equals now", []*storage_models.Secret{secret("now", now)}, []string{"now"}},
		{"mixed", []*storage_models.Secret{
			secret("zero", time.Time{}),
			secret("expired1", now.Add(-time.Second)),
			secret("future", now.Add(time.Second)),
			secret("now", now),
			secret("expired2", now.Add(-24*time.Hour)),
			secret("zero2", time.Time{}),
		}, []string{"zero", "future", "now", "zero2"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)

			clock := test_common.NewStubClock()
			clock.NowFunc = func() time.Time { return now }
			recorder := &recordingSecretValidator{}
			validator := NewSecretValidator(clock, []validators.SecretValidator{recorder}, test_common.NewTestLogger())

			result, err := validator.Validate(tc.secrets, &models.ParsedSecret{Id: "client", Credential: "x", Type: wicket.ParsedSecretTypesSharedSecret})
			a.NoError(err)
			a.False(result.Success)
			a.Equal(1, recorder.calls)

			got := make([]string, 0, len(recorder.received))
			for _, s := range recorder.received {
				got = append(got, s.Value)
			}
			a.Equal(tc.want, got)
		})
	}
}

// credentialSecretParser yields a shared secret with a configurable credential.
type credentialSecretParser struct{ id, credential string }

func (p credentialSecretParser) Parse(*http.Request) (*models.ParsedSecret, error) {
	return &models.ParsedSecret{Id: p.id, Type: wicket.ParsedSecretTypesSharedSecret, Credential: p.credential}, nil
}

func (p credentialSecretParser) GetAvailableAuthenticationMethods() []string { return nil }

func TestClientSecretValidatorHonoursSecretExpiration(t *testing.T) {
	const clientId = "multiple_secrets_hashed"

	cases := []struct {
		credential string
		valid      bool
	}{
		{"notexpired", true},
		{"secret", true},
		{"foobar", true},
		{"quux", true},
		{"expired", false},
		{"invalid", false},
	}

	for _, tc := range cases {
		t.Run(tc.credential, func(t *testing.T) {
			a := require.New(t)

			logger := test_common.NewTestLogger()
			clients, err := storage_memory.NewMemoryClientStore(clientValidationTestClients())
			a.NoError(err)

			validator := NewClientSecretValidator(
				logger,
				clients,
				NewSecretValidator(test_common.NewStubClock(), []validators.SecretValidator{NewHashedSharedSecretValidator(logger)}, logger),
				credentialSecretParser{id: clientId, credential: tc.credential},
			)

			result := validator.Validate(httptest.NewRequest(http.MethodPost, "https://wicket.test/connect/token", nil))
			if tc.valid {
				a.NoError(result.Error)
				a.NotNil(result.Client)
				a.Equal(clientId, result.Client.ClientId)
				return
			}
			a.Equal(wicket.TokenErrorsInvalidClient, result.Error)
			a.Nil(result.Client)
		})
	}
}
