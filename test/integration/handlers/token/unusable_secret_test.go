// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package token

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

// secretsOf returns one shared secret for each value; "nil" yields a nil one.
func secretsOf(values ...string) []*storage_models.Secret {
	secrets := make([]*storage_models.Secret, 0, len(values))
	for _, value := range values {
		if value == "nil" {
			secrets = append(secrets, nil)
			continue
		}
		secret := storage_models.NewSecret()
		secret.Value = value
		secrets = append(secrets, secret)
	}
	return secrets
}

func TestUnusableSecretsDoNotAffectTheOthers(t *testing.T) {
	good := utils.Sha256("secret")
	for _, tc := range []struct {
		name    string
		secrets []*storage_models.Secret
		valid   bool
	}{
		{"not base64 first", secretsOf("%%%", good), true},
		{"wrong length first", secretsOf("c2hvcnQ=", good), true},
		{"empty first", secretsOf("", good), true},
		{"nil first", secretsOf("nil", good), true},
		{"nil and unusable first", secretsOf("nil", "%%%", good), true},
		{"nil last", secretsOf(good, "nil"), true},
		{"unusable only", secretsOf("%%%", ""), false},
		{"nil only", secretsOf("nil"), false},
		{"none", nil, false},
		{"stored as plain text", secretsOf("secret"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := integration_common.NewWicketPipeline()
			for id, secrets := range map[string][]*storage_models.Secret{"tested": tc.secrets, "issuing": secretsOf(good)} {
				client := storage_models.NewClient()
				client.ClientId = id
				client.ClientSecrets = secrets
				client.AllowedScopes = []string{"api"}
				require.NoError(t, client.SetAllowedGrantTypes(wicket.GrantTypesClientCredentials))
				pipeline.Clients = append(pipeline.Clients, client)
			}
			scope := storage_models.NewApiScope()
			scope.Name = "api"
			pipeline.ApiScopes = append(pipeline.ApiScopes, scope)
			api := storage_models.NewApiResource()
			api.Name = "tested.api"
			api.Scopes = []string{"api"}
			api.ApiSecrets = tc.secrets
			pipeline.ApiResources = append(pipeline.ApiResources, api)
			pipeline.Initialize()
			t.Cleanup(pipeline.TestServer.Close)

			post := func(path string, form url.Values) (int, string) {
				response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+path, form)
				require.NoError(t, err)
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				return response.StatusCode, string(body)
			}
			request := url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}, "client_id": {"tested"}, "client_secret": {"secret"}}
			status, body := post(integration_common.TokenEndpoint, request)
			if tc.valid {
				require.Equal(t, http.StatusOK, status, body)
			} else {
				require.Equal(t, http.StatusBadRequest, status, body)
				require.Equal(t, "invalid_client", gjson.Get(body, "error").String())
			}

			request.Set("client_id", "issuing")
			status, body = post(integration_common.TokenEndpoint, request)
			require.Equal(t, http.StatusOK, status, body)
			status, body = post(integration_common.IntrospectionEndpoint, url.Values{
				"client_id": {"tested.api"}, "client_secret": {"secret"}, "token": {gjson.Get(body, "access_token").String()}})
			if tc.valid {
				require.Equal(t, http.StatusOK, status, body)
				require.True(t, gjson.Get(body, "active").Bool(), body)
			} else {
				require.Equal(t, http.StatusUnauthorized, status, body)
			}
		})
	}
}
