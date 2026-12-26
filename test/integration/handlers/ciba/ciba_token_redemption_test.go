// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

var (
	errRequestStoreUnavailable = errors.New("request store unavailable")
	errSigningUnavailable      = errors.New("signing credentials unavailable")
)

// failingRequestStore wraps the CIBA request store and, while failing is
// set, fails every update without touching the stored record.
type failingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	failing atomic.Bool
}

func (s *failingRequestStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	if s.failing.Load() {
		return errRequestStoreUnavailable
	}
	return s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
}

// countingRefreshStore counts the refresh tokens stored into it.
type countingRefreshStore struct {
	*storage_impl.RefreshTokenStore
	stored atomic.Int64
}

func (s *countingRefreshStore) StoreRefreshToken(ctx context.Context, handle string, token *storage_models.RefreshToken) error {
	err := s.RefreshTokenStore.StoreRefreshToken(ctx, handle, token)
	if err == nil {
		s.stored.Add(1)
	}
	return err
}

// failingSigningStore wraps a signing credential store and, while failing is
// set, answers as a store whose signing key is unavailable.
type failingSigningStore struct {
	storage.SigningCredentialStore
	failing atomic.Bool
}

func (s *failingSigningStore) GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error) {
	if s.failing.Load() {
		return nil, errSigningUnavailable
	}
	return s.SigningCredentialStore.GetSigningCredentials(ctx)
}

// redemptionFixture is a CIBA pipeline over an injected request store and
// a counting refresh token store, with signing stores a test can fail.
type redemptionFixture struct {
	*integration_common.WicketPipeline
	requests *failingRequestStore
	refresh  *countingRefreshStore
	signing  []*failingSigningStore
}

func newRedemptionFixture(t *testing.T, configure ...func(*integration_common.WicketPipeline)) *redemptionFixture {
	t.Helper()
	f := &redemptionFixture{
		requests: &failingRequestStore{BackchannelAuthenticationRequestStore: storage_memory.NewMemoryBackchannelAuthenticationRequestStore()},
		refresh:  &countingRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
	}
	hooks := append([]func(*integration_common.WicketPipeline){func(p *integration_common.WicketPipeline) {
		cfg := p.Root.ServerConfig()
		cfg.SetBackchannelAuthenticationRequestStore(f.requests)
		cfg.SetRefreshTokenStore(f.refresh)
		cfg.SetHandleStorage(storage.HandleStorageHashed)
	}}, configure...)
	f.WicketPipeline = newCibaPipeline(&capturingUserValidator{subject: "123"}, hooks...)
	t.Cleanup(f.TestServer.Close)
	// The container reads the signing stores through a provider on every
	// request, so wrapping them after initialization takes effect.
	for i, store := range f.SigningCredentialStores {
		wrapped := &failingSigningStore{SigningCredentialStore: store}
		f.SigningCredentialStores[i] = wrapped
		f.signing = append(f.signing, wrapped)
	}
	return f
}

func (f *redemptionFixture) failSigning(failing bool) {
	for _, store := range f.signing {
		store.failing.Store(failing)
	}
}

func (f *redemptionFixture) post(t *testing.T, endpoint string, form url.Values) (int, string) {
	t.Helper()
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+endpoint, form)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode, string(body)
}

// approved opens a CIBA request for scope and approves it in the store, as
// the host's authentication device would, and returns its auth_req_id.
func (f *redemptionFixture) approved(t *testing.T, scope string) string {
	t.Helper()
	status, body := f.post(t, integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id":     {"client1"},
		"client_secret": {"secret"},
		"scope":         {scope},
		"login_hint":    {"bob"},
	})
	require.Equal(t, http.StatusOK, status, "ciba: %s", body)
	id := gjson.Get(body, "auth_req_id").String()
	require.NotEmpty(t, id, "ciba: %s", body)

	stored := f.stored(t, id)
	approved := *stored
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	require.NoError(t, f.requests.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(context.Background(), id, &approved, stored.Version))
	return id
}

func (f *redemptionFixture) stored(t *testing.T, id string) *storage_models.BackchannelAuthenticationRequest {
	t.Helper()
	stored, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
	require.NoError(t, err)
	return stored
}

func (f *redemptionFixture) redeem(t *testing.T, id string) (int, string) {
	t.Helper()
	return f.post(t, integration_common.TokenEndpoint, url.Values{
		"grant_type":    {wicket.GrantTypeBackchannelAuthentication},
		"client_id":     {"client1"},
		"client_secret": {"secret"},
		"auth_req_id":   {id},
	})
}

// requireServerError asserts the fixed 500 the hosting middleware answers a
// non-protocol handler error with, carrying no token.
func requireServerError(t *testing.T, status int, body string) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, status, "redemption: %s", body)
	require.Equal(t, "Internal Server Error\n", body)
	for _, field := range []string{"access_token", "refresh_token", "id_token"} {
		require.Empty(t, gjson.Get(body, field).String(), "the failed redemption answered %s: %s", field, body)
	}
}

func requireInvalidGrant(t *testing.T, status int, body string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, status, "redemption: %s", body)
	require.Equal(t, wicket.TokenErrorsInvalidGrant.Error(), gjson.Get(body, "error").String(), "redemption: %s", body)
}

func (f *redemptionFixture) discovery(t *testing.T) map[string]any {
	t.Helper()
	response, err := f.TestServer.Client().Get(f.TestServer.URL + integration_common.DiscoveryEndpoint)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	document := map[string]any{}
	require.NoError(t, json.Unmarshal(body, &document))
	return document
}

// verifiedIdToken checks token against the JWKS published through discovery
// and returns its signing algorithm and claims.
func (f *redemptionFixture) verifiedIdToken(t *testing.T, token string) (string, map[string]any) {
	t.Helper()
	jwksUri, ok := f.discovery(t)["jwks_uri"].(string)
	require.True(t, ok)
	response, err := f.TestServer.Client().Get(jwksUri)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	set, err := jwk.Parse(body)
	require.NoError(t, err)
	_, err = jwt.Parse([]byte(token), jwt.WithKeySet(set), jwt.WithValidate(false))
	require.NoError(t, err, "the identity token must verify against the published JWKS")

	msg, err := jws.Parse([]byte(token))
	require.NoError(t, err)
	alg, ok := msg.Signatures()[0].ProtectedHeaders().Algorithm()
	require.True(t, ok, "the identity token names no alg")
	tokenClaims := map[string]any{}
	require.NoError(t, json.Unmarshal(msg.Payload(), &tokenClaims))
	return alg.String(), tokenClaims
}

// An approved request with openid offline_access redeems once into an
// access token, a refresh token and an identity token for the subject; the
// second redemption is invalid_grant.
func TestBackchannelRedemptionIssuesIdTokenUnderOpenId(t *testing.T) {
	f := newRedemptionFixture(t)
	id := f.approved(t, "openid profile scope1 offline_access")

	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "redemption: %s", body)
	accessToken := gjson.Get(body, "access_token").String()
	require.NotEmpty(t, accessToken, "no access token: %s", body)
	require.NotEmpty(t, gjson.Get(body, "refresh_token").String(), "no refresh token: %s", body)
	idToken := gjson.Get(body, "id_token").String()
	require.NotEmpty(t, idToken, "no identity token: %s", body)
	require.Equal(t, int64(1), f.refresh.stored.Load())

	alg, tokenClaims := f.verifiedIdToken(t, idToken)
	require.Equal(t, f.discovery(t)["issuer"], tokenClaims["iss"])
	require.Contains(t, []any{"client1", []any{"client1"}}, tokenClaims["aud"])
	require.Equal(t, "123", tokenClaims["sub"])
	atHash, err := utils.CreateHashClaimValue(accessToken, alg)
	require.NoError(t, err)
	require.Equal(t, atHash, tokenClaims["at_hash"])
	require.NotContains(t, tokenClaims, "nonce")
	require.Contains(t, tokenClaims, "exp")
	require.Contains(t, tokenClaims, "iat")
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusConsumed, f.stored(t, id).Status)

	status, body = f.redeem(t, id)
	requireInvalidGrant(t, status, body)
	require.Equal(t, int64(1), f.refresh.stored.Load())
}

// A request without openid redeems into no identity token.
func TestBackchannelRedemptionWithoutOpenIdIssuesNoIdToken(t *testing.T) {
	f := newRedemptionFixture(t)
	id := f.approved(t, "scope1 offline_access")

	status, body := f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "redemption: %s", body)
	require.NotEmpty(t, gjson.Get(body, "access_token").String(), "no access token: %s", body)
	require.NotEmpty(t, gjson.Get(body, "refresh_token").String(), "no refresh token: %s", body)
	require.Empty(t, gjson.Get(body, "id_token").String(), "identity token without openid: %s", body)
}

// When the store cannot persist the request as consumed, the redemption
// issues nothing and the request stays redeemable once the store recovers.
func TestBackchannelRedemptionConsumeFailureIssuesNothing(t *testing.T) {
	f := newRedemptionFixture(t)
	id := f.approved(t, "openid scope1 offline_access")
	countBefore := f.refresh.stored.Load()

	f.requests.failing.Store(true)
	status, body := f.redeem(t, id)
	f.requests.failing.Store(false)
	requireServerError(t, status, body)
	require.Equal(t, countBefore, f.refresh.stored.Load(), "a failed consume left a stored refresh token")
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, f.stored(t, id).Status)

	status, body = f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "retry: %s", body)
	require.NotEmpty(t, gjson.Get(body, "id_token").String(), "no identity token: %s", body)
	require.NotEmpty(t, gjson.Get(body, "refresh_token").String(), "no refresh token: %s", body)
	require.Equal(t, countBefore+1, f.refresh.stored.Load())

	status, body = f.redeem(t, id)
	requireInvalidGrant(t, status, body)
}

// When the identity token cannot be signed after the request was consumed,
// no refresh token is stored and the auth_req_id is spent.
func TestBackchannelRedemptionIdTokenFailureSpendsRequest(t *testing.T) {
	// Reference access tokens, so that only the identity token is signed.
	f := newRedemptionFixture(t, func(p *integration_common.WicketPipeline) {
		p.Clients[0].AccessTokenType = wicket.AccessTokenTypeReference
	})
	id := f.approved(t, "openid scope1 offline_access")
	countBefore := f.refresh.stored.Load()

	f.failSigning(true)
	status, body := f.redeem(t, id)
	f.failSigning(false)
	requireServerError(t, status, body)
	require.Equal(t, countBefore, f.refresh.stored.Load(), "a failed identity token left a stored refresh token")
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusConsumed, f.stored(t, id).Status)

	status, body = f.redeem(t, id)
	requireInvalidGrant(t, status, body)
	require.Equal(t, countBefore, f.refresh.stored.Load())
}
