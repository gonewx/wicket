// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type cibaResponseClock struct{}

func (cibaResponseClock) Now() time.Time { return time.Date(2026, 7, 8, 8, 0, 0, 0, time.UTC) }

type cibaTokenService struct{}

func (cibaTokenService) CreateAccessToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	return &storage_models.Token{}, nil
}

func (cibaTokenService) CreateIdentityToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	return &storage_models.Token{}, nil
}

func (cibaTokenService) CreateSecurityToken(ctx context.Context, token *storage_models.Token) (string, error) {
	return "access-token", nil
}

type cibaRefreshTokenService struct{}

func (cibaRefreshTokenService) CreateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenCreationRequest) (string, error) {
	return "", nil
}

func (cibaRefreshTokenService) UpdateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error) {
	return "", nil
}

func (cibaRefreshTokenService) ValidateRefreshToken(ctx context.Context, handle string, client *storage_models.Client) *validators_models.TokenValidationResult {
	return nil
}

func TestBackchannelAuthenticationTokenResponseConsumesRequest(t *testing.T) {
	t.Parallel()

	client := storage_models.NewClient()
	client.ClientId = "client"
	client.RequireClientSecret = false
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesBackchannelAuthentication); err != nil {
		t.Fatalf("set grants: %v", err)
	}
	clientStore, err := memory.NewMemoryClientStore([]*storage_models.Client{client})
	if err != nil {
		t.Fatalf("client store: %v", err)
	}
	requestStore := memory.NewMemoryBackchannelAuthenticationRequestStore()
	subject := claims.NewClaimsPrincipal(
		claims.WithClaimsPrincipalIdentity(
			claims.NewClaimsIdentity(
				claims.WithAuthenticationType(wicket.WicketAuthenticationType),
				claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("alice"))}),
			),
		),
	)
	state := &storage_models.BackchannelAuthenticationRequest{
		RequestId:       "request-id",
		ClientId:        client.ClientId,
		Subject:         subject,
		RequestedScopes: []string{wicket.StandardScopesOpenId},
		Status:          storage_models.BackchannelAuthenticationRequestStatusApproved,
		ExpirationTime:  time.Now().Add(time.Minute),
	}
	if err := requestStore.StoreBackchannelAuthenticationRequest(context.Background(), state.RequestId, state); err != nil {
		t.Fatalf("store request: %v", err)
	}
	validated := validators_models.NewValidatedTokenRequest()
	validated.SetClient(client, nil, "")
	validated.GrantType = wicket.GrantTypeBackchannelAuthentication
	validated.Subject = subject
	validated.BackchannelAuthenticationRequest = state
	validated.ValidatedResources = validators_models.NewResourceValidationResult()
	validated.ValidatedResources.ParsedScopes = []*validators_models.ParsedScopeValue{{RawValue: wicket.StandardScopesOpenId, ParsedName: wicket.StandardScopesOpenId}}

	generator := NewTokenResponseGeneratorWithBackchannelRequests(
		cibaResponseClock{},
		cibaTokenService{},
		cibaRefreshTokenService{},
		validators_impl.NewScopeParser(),
		nil,
		clientStore,
		requestStore,
		slog.Default(),
	)
	response, err := generator.Handle(context.Background(), validators_models.NewTokenRequestValidationResult(validated))
	if err != nil {
		t.Fatalf("handle response: %v", err)
	}
	if response.AccessToken != "access-token" {
		t.Fatalf("access token = %q", response.AccessToken)
	}
	stored, err := requestStore.FindBackchannelAuthenticationRequest(context.Background(), state.RequestId)
	if err != nil {
		t.Fatalf("find request: %v", err)
	}
	if stored.Status != storage_models.BackchannelAuthenticationRequestStatusConsumed {
		t.Fatalf("status = %q, want consumed", stored.Status)
	}
}

// consumeFailingRequestStore refuses every update with failure.
type consumeFailingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	failure error
}

func (s consumeFailingRequestStore) UpdateBackchannelAuthenticationRequest(context.Context, string, *storage_models.BackchannelAuthenticationRequest, int) error {
	return s.failure
}

// cibaIssuanceProbe fails the test when a token is created.
type cibaIssuanceProbe struct {
	cibaTokenService
	t *testing.T
}

func (p cibaIssuanceProbe) CreateAccessToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	p.t.Error("an access token was created for a request that was not consumed")
	return p.cibaTokenService.CreateAccessToken(ctx, request)
}

// A request that was updated or removed since it was validated, as by a
// revocation of the user's grants, is no longer a valid grant. Any other
// failure to consume it is a failure of the server.
func TestBackchannelAuthenticationTokenResponseWhenTheRequestCannotBeConsumed(t *testing.T) {
	t.Parallel()

	unavailable := errors.New("connection to host-1 lost")
	for name, test := range map[string]struct {
		failure          error
		wantInvalidGrant bool
	}{
		"updated meanwhile":         {storage.ErrVersionConflict, true},
		"removed meanwhile":         {storage.ErrNotFound, true},
		"removed, error is wrapped": {fmt.Errorf("adapter: %w", storage.ErrNotFound), true},
		"store cannot be reached":   {unavailable, false},
		"caller went away":          {context.Canceled, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			validated := validators_models.NewValidatedTokenRequest()
			client := storage_models.NewClient()
			client.ClientId = "client"
			validated.SetClient(client, nil, "")
			validated.GrantType = wicket.GrantTypeBackchannelAuthentication
			validated.BackchannelAuthenticationRequest = &storage_models.BackchannelAuthenticationRequest{RequestId: "request-id", ClientId: "client", Version: 1}
			generator := NewTokenResponseGeneratorWithBackchannelRequests(
				cibaResponseClock{},
				cibaIssuanceProbe{t: t},
				cibaRefreshTokenService{},
				validators_impl.NewScopeParser(),
				nil,
				nil,
				consumeFailingRequestStore{failure: test.failure},
				slog.Default(),
			)

			response, err := generator.Handle(context.Background(), validators_models.NewTokenRequestValidationResult(validated))

			if response != nil {
				t.Fatalf("response = %+v, want none", response)
			}
			if !errors.Is(err, test.failure) {
				t.Fatalf("error = %v, want it to unwrap to %v", err, test.failure)
			}
			if got := errors.Is(err, wicket.TokenErrorsInvalidGrant); got != test.wantInvalidGrant {
				t.Fatalf("error %q is invalid_grant: %t, want %t", err, got, test.wantInvalidGrant)
			}
		})
	}
}
