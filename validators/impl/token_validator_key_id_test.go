// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
	services_impl "github.com/gonewx/wicket/services/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

// hostKeys is key material as a host registers it.
type hostKeys struct {
	credential *tokens.SigningCredentials
	keys       []*models.SecurityKeyInfo
}

func (h hostKeys) GetSigningCredentials(context.Context, []string) (*tokens.SigningCredentials, error) {
	return h.credential, nil
}
func (h hostKeys) GetAllSigningCredentials(context.Context) ([]*tokens.SigningCredentials, error) {
	return []*tokens.SigningCredentials{h.credential}, nil
}
func (h hostKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return h.keys, nil
}

// The server accepts the tokens it signs itself whatever key id the host
// chose, and still refuses a signature by a key it does not hold.
func TestTokenValidatorAcceptsHostChosenKeyIds(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		signer      *rsa.PrivateKey
		signedKid   string
		algorithm   string
		validations []*models.SecurityKeyInfo
		refused     bool
	}{
		"custom key id":            {signer: key, signedKid: "2026-key-1", algorithm: "RS256", validations: []*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256", KeyId: "2026-key-1"}}},
		"no key id":                {signer: key, algorithm: "RS256", validations: []*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256"}}},
		"private validation key":   {signer: key, signedKid: "k", algorithm: "RS256", validations: []*models.SecurityKeyInfo{{Key: key, SigningAlgorithm: "RS256", KeyId: "k"}}},
		"one key, two algorithms":  {signer: key, algorithm: "PS256", validations: []*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256"}, {Key: &key.PublicKey, SigningAlgorithm: "PS256"}}},
		"foreign key, same key id": {signer: other, signedKid: "k", algorithm: "RS256", validations: []*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256", KeyId: "k"}}, refused: true},
		"algorithm not registered": {signer: key, signedKid: "k", algorithm: "PS256", validations: []*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256", KeyId: "k"}}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			credential, err := tokens.NewSigningCredentials(tc.signer, tokens.WithAlgorithm(tc.algorithm), tokens.WithKid(tc.signedKid))
			require.NoError(t, err)
			keys := hostKeys{credential: credential, keys: tc.validations}
			client := storage_models.NewClient()
			client.ClientId = "roclient"
			token, err := services_impl.NewTokenCreationService(keys, fixedTestClock{now: tokenTestNow}, config_options.NewWicketOptions(), nil).
				CreateToken(context.Background(), createAccessToken(client, "valid", 600, []string{"read"}))
			require.NoError(t, err)

			result, err := createTokenValidator(withTokenValidatorKeys(keys)).ValidateAccessToken(context.Background(), token, "")
			require.NoError(t, err)
			if tc.refused {
				require.ErrorIs(t, result.Error, wicket.ProtectedResourceErrorsInvalidToken)
				return
			}
			require.NoError(t, result.Error)
		})
	}
}
