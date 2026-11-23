// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// fixedValidationKeys publishes the configured validation keys (possibly nil or
// empty) with no error; signing is delegated unchanged.
type fixedValidationKeys struct {
	services.KeyMaterialService
	keys []*models.SecurityKeyInfo
}

func (k *fixedValidationKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return k.keys, nil
}

func TestEmptyValidationKeySetIsSetupError(t *testing.T) {
	t.Parallel()

	creator := createDefaultTokenCreator(nil)
	client := storage_models.NewClient()
	client.ClientId = "roclient"
	accessJwt, err := creator.CreateToken(context.Background(), createAccessToken(client, "valid", 600, []string{"read"}))
	require.NoError(t, err)
	identityJwt, err := creator.CreateToken(context.Background(), createIdentityToken("roclient", "valid"))
	require.NoError(t, err)

	keySets := map[string][]*models.SecurityKeyInfo{
		"empty": {},
		"nil":   nil,
	}
	for name, keySet := range keySets {
		keys := &fixedValidationKeys{KeyMaterialService: sharedKeyMaterial(), keys: keySet}

		t.Run(name+"/access token", func(t *testing.T) {
			t.Parallel()
			r := require.New(t)
			v := createTokenValidator(withTokenValidatorKeys(keys))
			logger, logs := captureLogger()
			v.logger = logger

			result, err := v.ValidateAccessToken(context.Background(), accessJwt, "")
			r.Nil(result)
			r.ErrorIs(err, errValidationKeySetup)
			assertSingleKeySetupErrorLog(t, logs.String())
		})

		t.Run(name+"/identity token", func(t *testing.T) {
			t.Parallel()
			r := require.New(t)
			v := createTokenValidator(withTokenValidatorKeys(keys))
			logger, logs := captureLogger()
			v.logger = logger

			result, err := v.ValidateIdentityToken(context.Background(), identityJwt, "roclient", true)
			r.Nil(result)
			r.ErrorIs(err, errValidationKeySetup)
			assertSingleKeySetupErrorLog(t, logs.String())
		})

		t.Run(name+"/reference token unaffected", func(t *testing.T) {
			t.Parallel()
			r := require.New(t)
			v := createTokenValidator(withTokenValidatorKeys(keys))

			result, err := v.ValidateAccessToken(context.Background(), "unknown-ref-handle", "")
			r.NoError(err)
			r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
		})
	}

	t.Run("healthy keys still reject a wrong signature", func(t *testing.T) {
		t.Parallel()
		r := require.New(t)
		v := createTokenValidator()

		result, err := v.ValidateIdentityToken(context.Background(), forgedIdentityTokenHint(t), "roclient", true)
		r.NoError(err)
		r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
	})
}

func assertSingleKeySetupErrorLog(t *testing.T, logs string) {
	t.Helper()
	var matches int
	for line := range strings.SplitSeq(logs, "\n") {
		if strings.Contains(line, "level=ERROR") && strings.Contains(line, "JWT validation key setup error") {
			matches++
		}
	}
	require.Equal(t, 1, matches, logs)
}
