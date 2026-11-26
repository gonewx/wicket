// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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

var (
	errOrderIdentityToken = errors.New("identity token unavailable")
	errOrderAccessToken   = errors.New("access token signing unavailable")
	errOrderRequestUpdate = errors.New("request store unavailable")
)

// orderLog records the calls made to the order stubs.
type orderLog struct {
	calls []string
}

func (l *orderLog) add(call string) { l.calls = append(l.calls, call) }

func (l *orderLog) count(call string) int {
	n := 0
	for _, c := range l.calls {
		if c == call {
			n++
		}
	}
	return n
}

const (
	callCreateAccessToken   = "CreateAccessToken"
	callCreateIdentityToken = "CreateIdentityToken"
	callSignAccessToken     = "CreateSecurityToken(access)"
	callSignIdentityToken   = "CreateSecurityToken(identity)"
	callCreateRefreshToken  = "CreateRefreshToken"
	callUpdateRequest       = "UpdateBackchannelAuthenticationRequest"
)

// orderRequestStore records CIBA request updates and fails them on request
// without delegating, so a failed update leaves the stored record as is.
type orderRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	log        *orderLog
	failUpdate bool
}

func (s *orderRequestStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.log.add(callUpdateRequest)
	if s.failUpdate {
		return errOrderRequestUpdate
	}
	return s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
}

// orderTokenService records its calls and fails identity token creation or
// access token signing on request.
type orderTokenService struct {
	log             *orderLog
	failIdentity    bool
	failAccessToken bool
}

func (s *orderTokenService) CreateAccessToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	s.log.add(callCreateAccessToken)
	return &storage_models.Token{Type: wicket.TokenTypesAccessToken}, nil
}

func (s *orderTokenService) CreateIdentityToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	s.log.add(callCreateIdentityToken)
	if s.failIdentity {
		return nil, errOrderIdentityToken
	}
	return &storage_models.Token{Type: wicket.TokenTypesIdentityToken}, nil
}

func (s *orderTokenService) CreateSecurityToken(ctx context.Context, token *storage_models.Token) (string, error) {
	if token.Type == wicket.TokenTypesIdentityToken {
		s.log.add(callSignIdentityToken)
		return "id-token", nil
	}
	s.log.add(callSignAccessToken)
	if s.failAccessToken {
		return "", errOrderAccessToken
	}
	return "access-token", nil
}

type orderRefreshTokenService struct {
	log *orderLog
}

func (s *orderRefreshTokenService) CreateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenCreationRequest) (string, error) {
	s.log.add(callCreateRefreshToken)
	return "refresh-token", nil
}

func (s *orderRefreshTokenService) UpdateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error) {
	return "", nil
}

func (s *orderRefreshTokenService) ValidateRefreshToken(ctx context.Context, handle string, client *storage_models.Client) *validators_models.TokenValidationResult {
	return nil
}

type orderClock struct{}

func (orderClock) Now() time.Time { return time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC) }

func orderSubject() *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(
		claims.WithClaimsPrincipalIdentity(
			claims.NewClaimsIdentity(
				claims.WithAuthenticationType(wicket.WicketAuthenticationType),
				claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("alice"))}),
			),
		),
	)
}

// orderFixture holds a generator over the order stubs and a validated
// request for grantType with scope openid offline_access.
type orderFixture struct {
	log       *orderLog
	tokens    *orderTokenService
	requests  *orderRequestStore
	generator *TokenResponseGenerator
	validated *validators_models.ValidatedTokenRequest
}

func newOrderFixture(t *testing.T, grantType string) *orderFixture {
	t.Helper()
	return newOrderFixtureWithScopes(t, grantType, []string{wicket.StandardScopesOpenId, wicket.StandardScopesOfflineAccess})
}

// newOrderFixtureWithScopes is newOrderFixture with the granted scopes.
func newOrderFixtureWithScopes(t *testing.T, grantType string, scopes []string) *orderFixture {
	t.Helper()
	client := storage_models.NewClient()
	client.ClientId = "client"
	client.RequireClientSecret = false
	client.AllowOfflineAccess = true
	clientStore, err := memory.NewMemoryClientStore([]*storage_models.Client{client})
	if err != nil {
		t.Fatalf("client store: %v", err)
	}
	log := &orderLog{}
	requestStore := &orderRequestStore{BackchannelAuthenticationRequestStore: memory.NewMemoryBackchannelAuthenticationRequestStore(), log: log}

	subject := orderSubject()
	validated := validators_models.NewValidatedTokenRequest()
	validated.SetClient(client, nil, "")
	validated.GrantType = grantType
	validated.Subject = subject
	validated.ValidatedResources = validators_models.NewResourceValidationResult()
	validated.ValidatedResources.Resources.OfflineAccess = true
	for _, scope := range scopes {
		validated.ValidatedResources.ParsedScopes = append(validated.ValidatedResources.ParsedScopes, &validators_models.ParsedScopeValue{RawValue: scope, ParsedName: scope})
	}

	switch grantType {
	case wicket.GrantTypeAuthorizationCode:
		code := storage_models.NewAuthorizationCode()
		code.ClientId = client.ClientId
		code.Subject = subject
		code.IsOpenId = true
		code.RequestedScopes = scopes
		validated.AuthorizationCode = code
	case wicket.GrantTypeDeviceCode:
		code := storage_models.NewDeviceCode()
		code.ClientId = client.ClientId
		code.Subject = subject
		code.IsOpenId = true
		code.RequestedScopes = scopes
		validated.DeviceCode = code
	case wicket.GrantTypeBackchannelAuthentication:
		state := &storage_models.BackchannelAuthenticationRequest{
			RequestId:       "request-id",
			ClientId:        client.ClientId,
			Subject:         subject,
			RequestedScopes: scopes,
			Status:          storage_models.BackchannelAuthenticationRequestStatusApproved,
			ExpirationTime:  orderClock{}.Now().Add(time.Minute),
		}
		if err := requestStore.StoreBackchannelAuthenticationRequest(context.Background(), state.RequestId, state); err != nil {
			t.Fatalf("store request: %v", err)
		}
		validated.BackchannelAuthenticationRequest = state
	default:
		t.Fatalf("unsupported grant type %q", grantType)
	}

	tokens := &orderTokenService{log: log}
	return &orderFixture{
		log:      log,
		tokens:   tokens,
		requests: requestStore,
		generator: NewTokenResponseGeneratorWithBackchannelRequests(
			orderClock{},
			tokens,
			&orderRefreshTokenService{log: log},
			validators_impl.NewScopeParser(),
			nil,
			clientStore,
			requestStore,
			slog.Default(),
		),
		validated: validated,
	}
}

func (f *orderFixture) handle() (*responses_models.TokenResponse, error) {
	return f.generator.Handle(context.Background(), validators_models.NewTokenRequestValidationResult(f.validated))
}

var openIdGrantTypes = []string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, wicket.GrantTypeBackchannelAuthentication}

// expectedCalls prefixes calls with the consume update a CIBA grant makes
// before it issues any token.
func expectedCalls(grantType string, calls ...string) []string {
	if grantType == wicket.GrantTypeBackchannelAuthentication {
		return append([]string{callUpdateRequest}, calls...)
	}
	return calls
}

// storedStatus returns the status of the fixture's stored CIBA request.
func (f *orderFixture) storedStatus(t *testing.T) storage_models.BackchannelAuthenticationRequestStatus {
	t.Helper()
	stored, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), f.validated.BackchannelAuthenticationRequest.RequestId)
	if err != nil {
		t.Fatalf("find request: %v", err)
	}
	return stored.Status
}

// A grant whose identity token cannot be issued stores no refresh token:
// the client never receives one, so it would be an orphan.
func TestIdTokenFailureCreatesNoRefreshToken(t *testing.T) {
	t.Parallel()
	for _, grantType := range openIdGrantTypes {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			f := newOrderFixture(t, grantType)
			f.tokens.failIdentity = true

			response, err := f.handle()
			if !errors.Is(err, errOrderIdentityToken) {
				t.Fatalf("error = %v, response = %+v; want the identity token error", err, response)
			}
			if n := f.log.count(callCreateRefreshToken); n != 0 {
				t.Fatalf("CreateRefreshToken called %d times after the identity token failed; calls %v", n, f.log.calls)
			}
		})
	}
}

// A successful grant issues the access token, then the identity token, and
// stores the refresh token last.
func TestRefreshTokenCreatedAfterIdToken(t *testing.T) {
	t.Parallel()
	for _, grantType := range openIdGrantTypes {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			f := newOrderFixture(t, grantType)

			response, err := f.handle()
			if err != nil {
				t.Fatalf("handle: %v", err)
			}
			if response.AccessToken != "access-token" || response.IdentityToken != "id-token" || response.RefreshToken != "refresh-token" {
				t.Fatalf("response = %+v", response)
			}
			want := expectedCalls(grantType, callCreateAccessToken, callSignAccessToken, callCreateIdentityToken, callSignIdentityToken, callCreateRefreshToken)
			if !slices.Equal(f.log.calls, want) {
				t.Fatalf("calls = %v, want %v", f.log.calls, want)
			}
		})
	}
}

// CIBA: an access token that cannot be signed stores no refresh token and
// leaves the request consumed.
func TestBackchannelAccessTokenFailureCreatesNoRefreshToken(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t, wicket.GrantTypeBackchannelAuthentication)
	f.tokens.failAccessToken = true

	response, err := f.handle()
	if !errors.Is(err, errOrderAccessToken) {
		t.Fatalf("error = %v, response = %+v; want the access token error", err, response)
	}
	if n := f.log.count(callCreateRefreshToken); n != 0 {
		t.Fatalf("CreateRefreshToken called %d times; calls %v", n, f.log.calls)
	}
	if status := f.storedStatus(t); status != storage_models.BackchannelAuthenticationRequestStatusConsumed {
		t.Fatalf("stored status = %q, want consumed", status)
	}
}

// CIBA: the request is persisted as consumed before any token is issued,
// then the access token, the identity token (openid) and last the refresh
// token are issued. The generator's own request is left untouched.
// Replaces TestBackchannelRefreshTokenAfterAccessToken, which pinned the old
// behaviour (no identity token).
func TestBackchannelConsumesFirstAndIssuesIdToken(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t, wicket.GrantTypeBackchannelAuthentication)

	response, err := f.handle()
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if response.AccessToken != "access-token" || response.IdentityToken != "id-token" || response.RefreshToken != "refresh-token" {
		t.Fatalf("response = %+v", response)
	}
	want := []string{callUpdateRequest, callCreateAccessToken, callSignAccessToken, callCreateIdentityToken, callSignIdentityToken, callCreateRefreshToken}
	if !slices.Equal(f.log.calls, want) {
		t.Fatalf("calls = %v, want %v", f.log.calls, want)
	}
	if status := f.storedStatus(t); status != storage_models.BackchannelAuthenticationRequestStatusConsumed {
		t.Fatalf("stored status = %q, want consumed", status)
	}
	if status := f.validated.BackchannelAuthenticationRequest.Status; status != storage_models.BackchannelAuthenticationRequestStatusApproved {
		t.Fatalf("validated request status = %q, want it untouched", status)
	}
}

// CIBA: a request that cannot be persisted as consumed issues and stores
// nothing and stays approved, redeemable once the store recovers.
func TestBackchannelConsumeFailureIssuesNothing(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t, wicket.GrantTypeBackchannelAuthentication)
	f.requests.failUpdate = true

	response, err := f.handle()
	if !errors.Is(err, errOrderRequestUpdate) {
		t.Fatalf("error = %v, response = %+v; want the update error", err, response)
	}
	if want := []string{callUpdateRequest}; !slices.Equal(f.log.calls, want) {
		t.Fatalf("calls = %v, want %v", f.log.calls, want)
	}
	if status := f.storedStatus(t); status != storage_models.BackchannelAuthenticationRequestStatusApproved {
		t.Fatalf("stored status = %q, want approved", status)
	}
}

// CIBA: an identity token failure after the consume stores no refresh token
// and leaves the request consumed.
func TestBackchannelIdTokenFailureLeavesRequestConsumed(t *testing.T) {
	t.Parallel()
	f := newOrderFixture(t, wicket.GrantTypeBackchannelAuthentication)
	f.tokens.failIdentity = true

	response, err := f.handle()
	if !errors.Is(err, errOrderIdentityToken) {
		t.Fatalf("error = %v, response = %+v; want the identity token error", err, response)
	}
	if n := f.log.count(callCreateRefreshToken); n != 0 {
		t.Fatalf("CreateRefreshToken called %d times; calls %v", n, f.log.calls)
	}
	if status := f.storedStatus(t); status != storage_models.BackchannelAuthenticationRequestStatusConsumed {
		t.Fatalf("stored status = %q, want consumed", status)
	}
}

// CIBA: a request without openid issues no identity token.
func TestBackchannelWithoutOpenIdIssuesNoIdToken(t *testing.T) {
	t.Parallel()
	f := newOrderFixtureWithScopes(t, wicket.GrantTypeBackchannelAuthentication, []string{"scope1", wicket.StandardScopesOfflineAccess})

	response, err := f.handle()
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if response.AccessToken != "access-token" || response.RefreshToken != "refresh-token" || response.IdentityToken != "" {
		t.Fatalf("response = %+v", response)
	}
	want := []string{callUpdateRequest, callCreateAccessToken, callSignAccessToken, callCreateRefreshToken}
	if !slices.Equal(f.log.calls, want) {
		t.Fatalf("calls = %v, want %v", f.log.calls, want)
	}
}
