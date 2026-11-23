// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

var errReferenceStoreDown = errors.New("reference store unavailable: secret-backend-detail")

// stubReferenceTokenStore answers every read with the configured token and
// error; writes are not exercised by the validator.
type stubReferenceTokenStore struct {
	storage.ReferenceTokenStore
	token *storage_models.Token
	err   error
}

func (s stubReferenceTokenStore) GetReferenceToken(context.Context, string) (*storage_models.Token, error) {
	return s.token, s.err
}

func TestReferenceTokenStoreReadOutcomes(t *testing.T) {
	t.Parallel()

	misses := map[string]stubReferenceTokenStore{
		"not found":         {err: storage.ErrNotFound},
		"wrapped not found": {err: fmt.Errorf("lookup %q: %w", "handle", storage.ErrNotFound)},
		"nil nil":           {},
	}
	for name, store := range misses {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := require.New(t)
			v := createTokenValidator(withTokenValidatorStore(store))

			result, err := v.ValidateAccessToken(context.Background(), "ref-handle", "")
			r.NoError(err)
			r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
		})
	}

	t.Run("store failure", func(t *testing.T) {
		t.Parallel()
		r := require.New(t)
		v := createTokenValidator(withTokenValidatorStore(stubReferenceTokenStore{err: errReferenceStoreDown}))

		result, err := v.ValidateAccessToken(context.Background(), "ref-handle", "")
		r.Nil(result)
		r.ErrorIs(err, errReferenceStoreDown)
		r.NotContains(err.Error(), "secret-backend-detail")
	})
}

// extraValidationKeys publishes the embedded validation keys plus one extra key;
// signing is delegated unchanged.
type extraValidationKeys struct {
	services.KeyMaterialService
	extra *models.SecurityKeyInfo
}

func (k *extraValidationKeys) GetValidationKeys(ctx context.Context) ([]*models.SecurityKeyInfo, error) {
	keys, err := k.KeyMaterialService.GetValidationKeys(ctx)
	if err != nil {
		return nil, err
	}
	return append(append([]*models.SecurityKeyInfo{}, keys...), k.extra), nil
}

func TestValidationKeySetupErrorsSurface(t *testing.T) {
	t.Parallel()

	creator := createDefaultTokenCreator(nil)
	client := storage_models.NewClient()
	client.ClientId = "roclient"
	accessJwt, err := creator.CreateToken(context.Background(), createAccessToken(client, "valid", 600, []string{"read"}))
	require.NoError(t, err)
	identityJwt, err := creator.CreateToken(context.Background(), createIdentityToken("roclient", "valid"))
	require.NoError(t, err)

	keys := &extraValidationKeys{KeyMaterialService: sharedKeyMaterial(), extra: cleanupBogusKey(t)}

	t.Run("access token", func(t *testing.T) {
		t.Parallel()
		r := require.New(t)
		v := createTokenValidator(withTokenValidatorKeys(keys))

		result, err := v.ValidateAccessToken(context.Background(), accessJwt, "")
		r.Nil(result)
		r.ErrorIs(err, errValidationKeySetup)
	})

	t.Run("identity token", func(t *testing.T) {
		t.Parallel()
		r := require.New(t)
		v := createTokenValidator(withTokenValidatorKeys(keys))

		result, err := v.ValidateIdentityToken(context.Background(), identityJwt, "roclient", true)
		r.Nil(result)
		r.ErrorIs(err, errValidationKeySetup)
	})

	t.Run("healthy keys still reject a wrong signature", func(t *testing.T) {
		t.Parallel()
		r := require.New(t)
		v := createTokenValidator()

		result, err := v.ValidateIdentityToken(context.Background(), forgedIdentityTokenHint(t), "roclient", true)
		r.NoError(err)
		r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
	})
}
