// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func clientWithJwtId(include bool) *storage_models.Client {
	client := storage_models.NewClient()
	client.IncludeJwtId = include
	return client
}

// TestCreateAccessTokenIncludeJwtIdFollowsClient: the assembled access token
// asks for a jwt id exactly when the requesting client is configured to, and
// not at all when the validated request names no client; serialization then
// emits a jti claim only for the tokens that asked for one.
func TestCreateAccessTokenIncludeJwtIdFollowsClient(t *testing.T) {
	for name, tc := range map[string]struct {
		client *storage_models.Client
		want   bool
	}{
		"client opts in":  {client: clientWithJwtId(true), want: true},
		"client opts out": {client: clientWithJwtId(false), want: false},
		"no client":       {client: nil, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			creation := &capturingTokenCreation{}
			svc := NewTokenService(nil, nil, creation, fixedClock{}, nil, config_options.NewWicketOptions(), nil, nil, nil)
			request := accessTokenRequest([]string{"api-one"}, "")
			request.ValidatedRequest.Client = tc.client

			token, err := svc.CreateAccessToken(context.Background(), request)
			require.NoError(t, err)
			require.Equal(t, tc.want, token.IncludeJwtId)

			_, err = svc.CreateSecurityToken(context.Background(), token)
			require.NoError(t, err)
			require.Same(t, token, creation.captured)
			jti := claimsOfType(creation.captured.Claims, wicket.JwtClaimTypesJwtId)
			if !tc.want {
				require.Empty(t, jti)
				return
			}
			require.Len(t, jti, 1)
			require.NotEmpty(t, jti[0].Value)
		})
	}
}

// TestCreateAccessTokenDefaultClientIncludesJwtId: a client built with the
// default configuration gets a jwt id.
func TestCreateAccessTokenDefaultClientIncludesJwtId(t *testing.T) {
	svc := NewTokenService(nil, nil, nil, fixedClock{}, nil, config_options.NewWicketOptions(), nil, nil, nil)
	request := accessTokenRequest(nil, "")
	request.ValidatedRequest.Client = storage_models.NewClient()

	token, err := svc.CreateAccessToken(context.Background(), request)

	require.NoError(t, err)
	require.True(t, token.IncludeJwtId)
}

// TestCreateTokenRejectsMissingInput: the token service refuses to assemble a
// token from a missing request, a missing validated request or, for an
// identity token, a validated request without a client, instead of producing
// a token without issuer or lifetime.
func TestCreateTokenRejectsMissingInput(t *testing.T) {
	svc := NewTokenService(nil, nil, nil, fixedClock{}, nil, config_options.NewWicketOptions(), nil, nil, nil)
	ctx := context.Background()

	t.Run("access token", func(t *testing.T) {
		for name, tc := range map[string]struct {
			request *responses_models.TokenCreationRequest
			wantErr string
		}{
			"nil request":           {request: nil, wantErr: "create access token: request is required"},
			"nil validated request": {request: &responses_models.TokenCreationRequest{}, wantErr: "create access token: validated request is required"},
		} {
			t.Run(name, func(t *testing.T) {
				var token *storage_models.Token
				var err error
				require.NotPanics(t, func() { token, err = svc.CreateAccessToken(ctx, tc.request) })
				require.EqualError(t, err, tc.wantErr)
				require.Nil(t, token)
			})
		}
	})

	t.Run("identity token", func(t *testing.T) {
		for name, tc := range map[string]struct {
			request *responses_models.TokenCreationRequest
			wantErr string
		}{
			"nil request":           {request: nil, wantErr: "create identity token: request is required"},
			"nil validated request": {request: &responses_models.TokenCreationRequest{}, wantErr: "create identity token: validated request is required"},
			"nil client": {
				request: &responses_models.TokenCreationRequest{ValidatedRequest: &validators_models.ValidatedRequest{ClientId: "relying-party"}},
				wantErr: "create identity token: client is required",
			},
		} {
			t.Run(name, func(t *testing.T) {
				var token *storage_models.Token
				var err error
				require.NotPanics(t, func() { token, err = svc.CreateIdentityToken(ctx, tc.request) })
				require.EqualError(t, err, tc.wantErr)
				require.Nil(t, token)
			})
		}
	})
}
