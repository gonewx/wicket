// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	test_setup "github.com/gonewx/wicket/test/integration/clients/setup"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	reuseJwtToReference       = "reuse.jwt.to.reference"
	reuseJwtToReferenceUpdate = "reuse.jwt.to.reference.update"
	reuseReferenceToJwt       = "reuse.reference.to.jwt"
	reuseLegacyNoClientId     = "reuse.legacy.no.client.id"
	reuseJwtIdOffToOn         = "reuse.jwtid.off.to.on"
	reuseJwtIdOnToOff         = "reuse.jwtid.on.to.off"
	reuseJwtIdUpdate          = "reuse.jwtid.update"
	reuseRoclientReference    = "roclient.reference"
)

// reuseFixture is a pipeline whose clients the test reconfigures between
// issuance and refresh: the in-memory client store hands out the very
// client values held here, so a change made to one reaches the token
// endpoint on the next request.
type reuseFixture struct {
	*revocationFixture
	clients map[string]*storage_models.Client
}

func newReuseFixture(t *testing.T) *reuseFixture {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	referenceTokens := storage_impl.NewReferenceTokenStore()
	pipeline.Root.ServerConfig().SetReferenceTokenStore(referenceTokens)
	refreshTokens := storage_impl.NewRefreshTokenStore()
	pipeline.Root.ServerConfig().SetRefreshTokenStore(refreshTokens)
	pipeline.Root.ServerConfig().SetHandleStorage(storage.HandleStorageHashed)

	clients := map[string]*storage_models.Client{}
	for id, c := range map[string]struct {
		tokenType wicket.AccessTokenType
		update    bool
		jwtId     bool
	}{
		reuseJwtToReference:       {wicket.AccessTokenTypeJwt, false, true},
		reuseJwtToReferenceUpdate: {wicket.AccessTokenTypeJwt, true, true},
		reuseReferenceToJwt:       {wicket.AccessTokenTypeReference, false, true},
		reuseLegacyNoClientId:     {wicket.AccessTokenTypeReference, false, true},
		reuseJwtIdOffToOn:         {wicket.AccessTokenTypeJwt, false, false},
		reuseJwtIdOnToOff:         {wicket.AccessTokenTypeJwt, false, true},
		reuseJwtIdUpdate:          {wicket.AccessTokenTypeJwt, true, false},
	} {
		client := issuanceClient(id, c.tokenType, wicket.GrantTypesResourceOwnerPasswordAndClientCredentials)
		client.UpdateAccessTokenClaimsOnRefresh = c.update
		client.IncludeJwtId = c.jwtId
		clients[id] = client
		pipeline.Clients = append(pipeline.Clients, client)
	}
	// The shared integration fixture client: a password grant reference client
	// with offline access, used as is.
	for _, client := range test_setup.GetClients() {
		if client.ClientId == reuseRoclientReference {
			clients[client.ClientId] = client
			pipeline.Clients = append(pipeline.Clients, client)
		}
	}
	require.Contains(t, clients, reuseRoclientReference, "the shared client fixture must define %s", reuseRoclientReference)

	resource := storage_models.NewApiResource()
	resource.Name = "api1"
	apiSecret := storage_models.NewSecret()
	apiSecret.Value = utils.Sha256(secret)
	resource.ApiSecrets = []*storage_models.Secret{apiSecret}
	resource.Scopes = []string{"api1"}
	pipeline.ApiResources = append(pipeline.ApiResources, resource)

	scope := storage_models.NewApiScope()
	scope.Name = "api1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)

	bob := test.NewTestUser()
	bob.SubjectId = "1"
	bob.Username = "bob"
	bob.Password = "bob"
	pipeline.Users = append(pipeline.Users, bob)

	pipeline.Initialize()
	return &reuseFixture{
		revocationFixture: &revocationFixture{WicketPipeline: pipeline, referenceTokens: referenceTokens, refreshTokens: refreshTokens},
		clients:           clients,
	}
}

// issue runs a password grant with offline access and returns the access
// and refresh tokens.
func (f *reuseFixture) issue(t *testing.T, clientId string) (string, string) {
	t.Helper()
	status, body := postToken(t, f.revocationFixture, passwordForm(clientId, "bob", "api1 offline_access"))
	require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
	access := gjson.Get(body, "access_token").String()
	refresh := gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, access, "token endpoint: %s", body)
	require.NotEmpty(t, refresh, "token endpoint: %s", body)
	return access, refresh
}

// refresh redeems the refresh token and returns the reissued access token and
// the rotated refresh token.
func (f *reuseFixture) refresh(t *testing.T, clientId string, refresh string) (string, string) {
	t.Helper()
	status, body := postToken(t, f.revocationFixture, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientId},
		"client_secret": {secret},
		"refresh_token": {refresh},
	})
	require.Equal(t, http.StatusOK, status, "refresh exchange: %s", body)
	access := gjson.Get(body, "access_token").String()
	next := gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, access, "refresh exchange: %s", body)
	require.NotEmpty(t, next, "refresh exchange: %s", body)
	return access, next
}

func (f *reuseFixture) requireReferenceHandle(t *testing.T, token string) {
	t.Helper()
	require.NotContains(t, token, ".", "expected a reference handle, got %q", token)
	require.True(t, introspectActive(t, f.revocationFixture, token), "reference handle must introspect active")
}

// TestRefreshReuseFollowsClientAccessTokenType: an access token reissued
// from a refresh token takes the form the client is configured with at the
// time of the exchange, not the form it had when the refresh token was
// issued, whether or not the client updates claims on refresh.
func TestRefreshReuseFollowsClientAccessTokenType(t *testing.T) {
	f := newReuseFixture(t)

	for _, clientId := range []string{reuseJwtToReference, reuseJwtToReferenceUpdate} {
		t.Run(clientId, func(t *testing.T) {
			access, refresh := f.issue(t, clientId)
			jwtPayload(t, access)

			f.clients[clientId].AccessTokenType = wicket.AccessTokenTypeReference

			reissued, refresh := f.refresh(t, clientId, refresh)
			f.requireReferenceHandle(t, reissued)

			reissued, _ = f.refresh(t, clientId, refresh)
			f.requireReferenceHandle(t, reissued)
		})
	}

	t.Run(reuseReferenceToJwt, func(t *testing.T) {
		access, refresh := f.issue(t, reuseReferenceToJwt)
		f.requireReferenceHandle(t, access)

		f.clients[reuseReferenceToJwt].AccessTokenType = wicket.AccessTokenTypeJwt

		reissued, _ := f.refresh(t, reuseReferenceToJwt, refresh)
		payload := jwtPayload(t, reissued)
		require.Equal(t, reuseReferenceToJwt, payload.Get("client_id").String(), "payload: %s", payload.Raw)
	})

	t.Run(reuseRoclientReference, func(t *testing.T) {
		access, refresh := f.issue(t, reuseRoclientReference)
		f.requireReferenceHandle(t, access)

		f.clients[reuseRoclientReference].AccessTokenType = wicket.AccessTokenTypeJwt

		reissued, _ := f.refresh(t, reuseRoclientReference, refresh)
		payload := jwtPayload(t, reissued)
		require.Equal(t, reuseRoclientReference, payload.Get("client_id").String(), "payload: %s", payload.Raw)
	})
}

// TestRefreshReuseOfLegacyAccessTokenWithoutClientId: an access token model
// saved before the client id was recorded on it is reissued as a reference
// handle of the current client instead of failing.
func TestRefreshReuseOfLegacyAccessTokenWithoutClientId(t *testing.T) {
	f := newReuseFixture(t)
	_, refresh := f.issue(t, reuseLegacyNoClientId)

	ctx := context.Background()
	stored, err := f.refreshTokens.GetRefreshToken(ctx, storage.HandleKey(storage.HandleKindRefreshToken, refresh))
	require.NoError(t, err)
	saved := stored.GetAccessToken("")
	require.NotNil(t, saved, "the refresh token must carry its access token model")
	saved.ClientId = ""
	require.NoError(t, f.refreshTokens.UpdateRefreshToken(ctx, storage.HandleKey(storage.HandleKindRefreshToken, refresh), stored, stored.Version))

	reissued, _ := f.refresh(t, reuseLegacyNoClientId, refresh)
	f.requireReferenceHandle(t, reissued)
}
