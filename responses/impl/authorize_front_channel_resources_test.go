// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/common"
)

// recordingTokenService keeps the requests for tokens.
type recordingTokenService struct {
	services.TokenService
	access, identity *responses_models.TokenCreationRequest
}

func (s *recordingTokenService) CreateAccessToken(_ context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	s.access = request
	return &storage_models.Token{}, nil
}

func (s *recordingTokenService) CreateIdentityToken(_ context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	s.identity = request
	return &storage_models.Token{}, nil
}

func (s *recordingTokenService) CreateSecurityToken(context.Context, *storage_models.Token) (string, error) {
	return "token", nil
}

// Only the access token of the authorization response leaves isolated
// resources out; the identity token is made for the whole grant.
func TestFrontChannelIdentityTokenIsMadeForTheWholeGrant(t *testing.T) {
	t.Parallel()

	req := consentedRequest(t, nil, map[string]string{"https://api/a": "a", "https://api/c": "c"}, false)
	for _, resource := range req.ValidatedResources.Resources.ApiResources() {
		resource.RequireResourceGap = resource.Name == "https://api/a"
	}
	req.ResponseType = "id_token token"
	tokens := &recordingTokenService{}
	generator := &AuthorizeResponseGenerator{options: &config_options.WicketOptions{}, TokenService: tokens, logger: common.NewTestLogger()}
	_, err := generator.createImplicitFlow(context.Background(), req, "")
	require.NoError(t, err)
	require.Equal(t, []string{"c"}, tokens.access.ValidatedResources.RawScopeValues())
	require.Same(t, req.ValidatedResources, tokens.identity.ValidatedResources)
}
