// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	jwtIdClientOn        = "jwtid.client.on"
	jwtIdClientOff       = "jwtid.client.off"
	jwtIdClientOnUpdate  = "jwtid.client.on.update"
	jwtIdClientOffUpdate = "jwtid.client.off.update"
	jwtIdClientReference = "jwtid.client.reference"
)

func jwtIdClient(id string) *storage_models.Client {
	return issuanceClient(id, wicket.AccessTokenTypeJwt, wicket.GrantTypesResourceOwnerPasswordAndClientCredentials)
}

// newJwtIdPipeline assembles the real composition root with two JWT clients
// that differ only in IncludeJwtId: one left at the default (on), one with it
// switched off.
func newJwtIdPipeline(t *testing.T) *revocationFixture {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	clients := map[string]struct{ jwtId, update bool }{
		jwtIdClientOn:        {jwtId: true, update: false},
		jwtIdClientOff:       {jwtId: false, update: false},
		jwtIdClientOnUpdate:  {jwtId: true, update: true},
		jwtIdClientOffUpdate: {jwtId: false, update: true},
	}
	for id, c := range clients {
		client := jwtIdClient(id)
		if !c.jwtId {
			client.IncludeJwtId = false
		}
		client.UpdateAccessTokenClaimsOnRefresh = c.update
		pipeline.Clients = append(pipeline.Clients, client)
	}
	// A reference client left at the default IncludeJwtId (on).
	pipeline.Clients = append(pipeline.Clients,
		issuanceClient(jwtIdClientReference, wicket.AccessTokenTypeReference, wicket.GrantTypesResourceOwnerPasswordAndClientCredentials))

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
	return &revocationFixture{WicketPipeline: pipeline}
}

// jwtPayload decodes the payload segment of a compact JWS.
func jwtPayload(t *testing.T, token string) gjson.Result {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "expected a three part JWT, got %q", token)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return gjson.ParseBytes(payload)
}

func issueJwtAccessToken(t *testing.T, f *revocationFixture, form url.Values) string {
	t.Helper()
	status, body := postToken(t, f, form)
	require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
	access := gjson.Get(body, "access_token").String()
	require.NotEmpty(t, access)
	return access
}

// TestAccessTokenJwtIdFollowsClientConfiguration: a JWT access token issued
// at the token endpoint carries a fresh jti exactly when the client is
// configured with IncludeJwtId (the default), for both a user and a client
// credentials grant.
func TestAccessTokenJwtIdFollowsClientConfiguration(t *testing.T) {
	f := newJwtIdPipeline(t)
	grants := map[string]func(clientId string) url.Values{
		"password": func(clientId string) url.Values {
			return passwordForm(clientId, "bob", "api1")
		},
		"client_credentials": func(clientId string) url.Values {
			return url.Values{
				"grant_type":    {"client_credentials"},
				"client_id":     {clientId},
				"client_secret": {secret},
				"scope":         {"api1"},
			}
		},
	}
	for name, form := range grants {
		t.Run(name+" with jti", func(t *testing.T) {
			first := jwtPayload(t, issueJwtAccessToken(t, f, form(jwtIdClientOn)))
			second := jwtPayload(t, issueJwtAccessToken(t, f, form(jwtIdClientOn)))

			require.True(t, first.Get("jti").Exists(), "payload: %s", first.Raw)
			require.NotEmpty(t, first.Get("jti").String())
			require.NotEmpty(t, second.Get("jti").String())
			require.NotEqual(t, first.Get("jti").String(), second.Get("jti").String(), "jti must be fresh per token")
		})
		t.Run(name+" without jti", func(t *testing.T) {
			payload := jwtPayload(t, issueJwtAccessToken(t, f, form(jwtIdClientOff)))

			require.False(t, payload.Get("jti").Exists(), "payload: %s", payload.Raw)
			require.Equal(t, jwtIdClientOff, payload.Get("client_id").String())
		})
	}
}

// TestRefreshedAccessTokenJwtIdFollowsClientConfiguration: an access token
// reissued from a refresh token issued after this change carries a fresh jti
// exactly when the client opts in, whether or not its claims are updated on
// refresh.
func TestRefreshedAccessTokenJwtIdFollowsClientConfiguration(t *testing.T) {
	f := newJwtIdPipeline(t)
	for _, tc := range []struct {
		clientId string
		wantJti  bool
	}{
		{jwtIdClientOn, true},
		{jwtIdClientOff, false},
		{jwtIdClientOnUpdate, true},
		{jwtIdClientOffUpdate, false},
	} {
		t.Run(tc.clientId, func(t *testing.T) {
			status, body := postToken(t, f, passwordForm(tc.clientId, "bob", "api1 offline_access"))
			require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
			original := jwtPayload(t, gjson.Get(body, "access_token").String())
			refresh := gjson.Get(body, "refresh_token").String()
			require.NotEmpty(t, refresh, "token endpoint: %s", body)

			status, body = postToken(t, f, url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {tc.clientId},
				"client_secret": {secret},
				"refresh_token": {refresh},
			})
			require.Equal(t, http.StatusOK, status, "refresh exchange: %s", body)
			reissued := jwtPayload(t, gjson.Get(body, "access_token").String())

			if !tc.wantJti {
				require.False(t, original.Get("jti").Exists(), "payload: %s", original.Raw)
				require.False(t, reissued.Get("jti").Exists(), "payload: %s", reissued.Raw)
				return
			}
			require.NotEmpty(t, original.Get("jti").String(), "payload: %s", original.Raw)
			require.NotEmpty(t, reissued.Get("jti").String(), "payload: %s", reissued.Raw)
			require.NotEqual(t, original.Get("jti").String(), reissued.Get("jti").String(), "jti must be fresh per token")
		})
	}
}

// TestReferenceAccessTokenIntrospectionReturnsJwtId: a reference access token
// of a client with IncludeJwtId on is stored with a jti, which introspection
// returns.
func TestReferenceAccessTokenIntrospectionReturnsJwtId(t *testing.T) {
	f := newJwtIdPipeline(t)
	handle := issueJwtAccessToken(t, f, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {jwtIdClientReference},
		"client_secret": {secret},
		"scope":         {"api1"},
	})
	require.NotContains(t, handle, ".", "expected a reference handle, got %q", handle)

	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+integration_common.IntrospectionEndpoint, strings.NewReader(url.Values{"token": {handle}}.Encode()))
	require.NoError(t, err)
	request.SetBasicAuth("api1", secret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "introspection: %s", body)

	result := gjson.ParseBytes(body)
	require.True(t, result.Get("active").Bool(), "introspection: %s", body)
	require.NotEmpty(t, result.Get("jti").String(), "introspection: %s", body)
}
