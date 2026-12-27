// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto"
	"encoding/json"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	test_common "github.com/gonewx/wicket/test/common"
)

// The server signs every kind of JWT with the same keys. Only the type in the
// header keeps one made for another purpose from passing as an access token.
func TestAccessTokenNeedsItsType(t *testing.T) {
	t.Parallel()

	credential, err := test_common.LoadSigningCredentials()
	require.NoError(t, err)
	keys := hostKeys{keys: []*models.SecurityKeyInfo{{Key: credential.Key.(crypto.Signer).Public(), SigningAlgorithm: credential.Algorithm}}}
	payload, err := json.Marshal(map[string]any{
		"iss":       tokenTestIssuer,
		"aud":       "api",
		"client_id": "roclient",
		"sub":       "valid",
		"scope":     "read",
		"iat":       tokenTestNow.Unix(),
		"nbf":       tokenTestNow.Unix(),
		"exp":       tokenTestNow.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		typ     any // nil leaves the parameter out
		wantErr error
	}{
		"access token": {typ: "at+jwt"},
		"plain JWT":    {typ: "JWT", wantErr: wicket.ProtectedResourceErrorsInvalidToken},
		"logout token": {typ: "logout+jwt", wantErr: wicket.ProtectedResourceErrorsInvalidToken},
		"empty type":   {typ: "", wantErr: wicket.ProtectedResourceErrorsInvalidToken},
		"no type":      {wantErr: wicket.ProtectedResourceErrorsInvalidToken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			header := jws.NewHeaders()
			if tc.typ != nil {
				require.NoError(t, header.Set(jws.TypeKey, tc.typ))
			}
			token, err := jws.Sign(payload, jws.WithKey(jwa.RS256(), credential.Key, jws.WithProtectedHeaders(header)))
			require.NoError(t, err)

			result, err := createTokenValidator(withTokenValidatorKeys(keys)).ValidateAccessToken(context.Background(), string(token), "")
			require.NoError(t, err)
			require.ErrorIs(t, result.Error, tc.wantErr)
		})
	}
}

// A reference token is refused once its client is gone or disabled.
func TestReferenceTokenNeedsAUsableClient(t *testing.T) {
	t.Parallel()

	enabled, disabled := storage_models.NewClient(), storage_models.NewClient()
	enabled.ClientId, enabled.Enabled = "enabled", true
	disabled.ClientId, disabled.Enabled = "disabled", false
	clients, err := storage_memory.NewMemoryClientStore([]*storage_models.Client{enabled, disabled})
	require.NoError(t, err)

	for clientId, wantErr := range map[string]error{
		"enabled":  nil,
		"disabled": wicket.ProtectedResourceErrorsInvalidToken,
		"unknown":  wicket.ProtectedResourceErrorsInvalidToken,
	} {
		t.Run(clientId, func(t *testing.T) {
			t.Parallel()
			client := storage_models.NewClient()
			client.ClientId = clientId
			store := createReferenceTokenStore()
			require.NoError(t, store.StoreReferenceToken(context.Background(), "handle", createAccessToken(client, "valid", 600, []string{"read"})))
			validator := createTokenValidator(withTokenValidatorStore(store))
			validator.clients = clients

			result, err := validator.ValidateAccessToken(context.Background(), "handle", "")
			require.NoError(t, err)
			require.ErrorIs(t, result.Error, wantErr)
		})
	}
}
