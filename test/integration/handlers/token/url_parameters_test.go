// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package token

import (
	"bytes"
	"io"
	"log/slog"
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

// TestScopeInTheUrlYieldsNoToken sends the scope meant to narrow a token in the
// URL. Ignoring it would issue a token for everything the client may have.
func TestScopeInTheUrlYieldsNoToken(t *testing.T) {
	pipeline := integration_common.NewWicketPipeline()
	client := storage_models.NewClient()
	client.ClientId = "client"
	client.ClientSecrets = secretsOf(utils.Sha256("secret"))
	client.AllowedScopes = []string{"api1", "api2"}
	require.NoError(t, client.SetAllowedGrantTypes(wicket.GrantTypesClientCredentials))
	pipeline.Clients = append(pipeline.Clients, client)
	for _, name := range client.AllowedScopes {
		scope := storage_models.NewApiScope()
		scope.Name = name
		pipeline.ApiScopes = append(pipeline.ApiScopes, scope)
	}
	var logs bytes.Buffer
	pipeline.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	pipeline.Initialize()

	post := func(query string, form url.Values) (int, string) {
		response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+integration_common.TokenEndpoint+query, form)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.StatusCode, string(body)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"client"}, "client_secret": {"secret"}}
	status, body := post("?scope=api1", form)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_request", gjson.Get(body, "error").String())

	form.Set("scope", "api1")
	status, body = post("", form)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, "api1", gjson.Get(body, "scope").String())

	// Neither the answer nor the log repeats a credential sent this way.
	form.Del("client_secret")
	status, body = post("?client_secret=private-7f3a&password=private-9b1c", form)
	require.Equal(t, http.StatusBadRequest, status, body)
	pipeline.TestServer.Close()
	for _, text := range []string{body, logs.String()} {
		require.NotContains(t, text, "private-7f3a")
		require.NotContains(t, text, "private-9b1c")
	}
}
