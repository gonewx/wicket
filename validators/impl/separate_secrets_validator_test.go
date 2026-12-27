// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	storage_models "github.com/gonewx/wicket/storage/models"
	test_common "github.com/gonewx/wicket/test/common"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func storedSecret(value string) *storage_models.Secret {
	secret := storage_models.NewSecret()
	secret.Value = value
	return secret
}

func TestSeparateSecretsValidatorSurvivesUnusableSecrets(t *testing.T) {
	good := storedSecret(utils.Sha256("secret"))
	other := storedSecret(utils.Sha256("other"))
	noBase64 := storedSecret("%%%")
	wrongLength := storedSecret("c2hvcnQ=")
	empty := storedSecret("")
	plain := storedSecret("secret")
	expired := storedSecret(utils.Sha256("secret"))
	expired.Expiration = time.Now().Add(-time.Hour)

	for _, tc := range []struct {
		name    string
		secrets []*storage_models.Secret
		want    bool
	}{
		{"not base64 first", []*storage_models.Secret{noBase64, good}, true},
		{"wrong length first", []*storage_models.Secret{wrongLength, good}, true},
		{"empty first", []*storage_models.Secret{empty, good}, true},
		{"unusable last", []*storage_models.Secret{good, noBase64, wrongLength, empty}, true},
		{"all kinds first", []*storage_models.Secret{noBase64, nil, wrongLength, expired, empty, other, good}, true},
		{"nil first", []*storage_models.Secret{nil, good}, true},
		{"nil in between", []*storage_models.Secret{other, nil, good}, true},
		{"nil last", []*storage_models.Secret{good, nil}, true},
		{"unusable only", []*storage_models.Secret{noBase64, wrongLength, empty}, false},
		{"nil only", []*storage_models.Secret{nil, nil}, false},
		{"none", nil, false},
		{"expired only", []*storage_models.Secret{expired}, false},
		{"stored as plain text", []*storage_models.Secret{plain}, false},
		{"another secret and unusable ones", []*storage_models.Secret{noBase64, other, nil}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := test_common.NewTestLogger()
			validator := NewSeparateSecretsValidator(NewSecretValidator(test_common.NewStubClock(),
				[]validators.SecretValidator{NewHashedSharedSecretValidator(logger)}, logger))
			result, err := validator.Validate(tc.secrets, &models.ParsedSecret{
				Id: "client", Credential: "secret", Type: wicket.ParsedSecretTypesSharedSecret})
			require.NoError(t, err)
			require.Equal(t, tc.want, result.Success)
		})
	}
}

// scriptedSecretsValidator records the lists it is given and answers them in
// turn.
type scriptedSecretsValidator struct {
	lists  [][]*storage_models.Secret
	answer func(call int) (*validators_models.SecretValidationResult, error)
}

func (s *scriptedSecretsValidator) Validate(secrets []*storage_models.Secret, _ *models.ParsedSecret) (*validators_models.SecretValidationResult, error) {
	s.lists = append(s.lists, secrets)
	return s.answer(len(s.lists))
}

func TestSeparateSecretsValidatorCallsTheWrappedValidator(t *testing.T) {
	first, second, third := storedSecret("1"), storedSecret("2"), storedSecret("3")
	succeed := func(int) (*validators_models.SecretValidationResult, error) {
		return &validators_models.SecretValidationResult{Success: true}, nil
	}

	t.Run("once with an empty list when there is no secret", func(t *testing.T) {
		for _, secrets := range [][]*storage_models.Secret{nil, {}, {nil}, {nil, nil}} {
			inner := &scriptedSecretsValidator{answer: succeed}
			result, err := NewSeparateSecretsValidator(inner).Validate(secrets, nil)
			require.NoError(t, err)
			require.True(t, result.Success)
			require.Equal(t, [][]*storage_models.Secret{{}}, inner.lists)
		}
	})
	t.Run("once for each secret until one succeeds", func(t *testing.T) {
		inner := &scriptedSecretsValidator{answer: func(call int) (*validators_models.SecretValidationResult, error) {
			if call == 1 {
				return nil, errors.New("unreadable")
			}
			return succeed(call)
		}}
		result, err := NewSeparateSecretsValidator(inner).Validate([]*storage_models.Secret{first, nil, second, third}, nil)
		require.NoError(t, err)
		require.True(t, result.Success)
		require.Equal(t, [][]*storage_models.Secret{{first}, {second}}, inner.lists)
	})
	t.Run("an error is no success", func(t *testing.T) {
		inner := &scriptedSecretsValidator{answer: func(int) (*validators_models.SecretValidationResult, error) {
			return &validators_models.SecretValidationResult{Success: true}, errors.New("unreadable")
		}}
		_, err := NewSeparateSecretsValidator(inner).Validate([]*storage_models.Secret{first}, nil)
		require.Error(t, err)
	})
}

// prefixSecretValidator reads a format of the host.
type prefixSecretValidator struct{}

func (prefixSecretValidator) Validate(secrets []*storage_models.Secret, parsed *models.ParsedSecret) (*validators_models.SecretValidationResult, error) {
	for _, secret := range secrets {
		if value, ok := strings.CutPrefix(secret.Value, "custom:"); ok && value == parsed.Credential {
			return &validators_models.SecretValidationResult{Success: true}, nil
		}
	}
	return &validators_models.SecretValidationResult{}, nil
}

func TestSeparateSecretsValidatorKeepsCustomFormats(t *testing.T) {
	logger := test_common.NewTestLogger()
	validator := NewSeparateSecretsValidator(NewSecretValidator(test_common.NewStubClock(),
		[]validators.SecretValidator{NewHashedSharedSecretValidator(logger), prefixSecretValidator{}}, logger))
	result, err := validator.Validate([]*storage_models.Secret{storedSecret("%%%"), storedSecret("custom:secret")},
		&models.ParsedSecret{Id: "client", Credential: "secret", Type: wicket.ParsedSecretTypesSharedSecret})
	require.NoError(t, err)
	require.True(t, result.Success)
}
