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

// TestClientWithACertificateSubjectAndNoMethod covers clients that look
// protected by a certificate while nothing asks for one. The answer is the one
// an unknown client gets.
func TestClientWithACertificateSubjectAndNoMethod(t *testing.T) {
	pipeline := integration_common.NewWicketPipeline()
	for _, public := range []bool{false, true} {
		client := storage_models.NewClient()
		client.ClientId = map[bool]string{false: "confidential", true: "public"}[public]
		client.RequireClientSecret = !public
		client.ClientSecrets = secretsOf(utils.Sha256("secret"))
		client.AllowedScopes = []string{"api1"}
		client.TlsClientAuthSanDns = "client.example"
		require.NoError(t, client.SetAllowedGrantTypes(wicket.GrantTypesClientCredentials))
		pipeline.Clients = append(pipeline.Clients, client)
	}
	scope := storage_models.NewApiScope()
	scope.Name = "api1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)
	var logs bytes.Buffer
	pipeline.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	pipeline.Initialize()

	bodies := map[string]string{}
	for _, form := range []url.Values{
		{"client_id": {"confidential"}, "client_secret": {"secret"}},
		{"client_id": {"public"}},
		{"client_id": {"unknown"}, "client_secret": {"secret"}},
	} {
		form.Set("grant_type", "client_credentials")
		response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+integration_common.TokenEndpoint, form)
		require.NoError(t, err)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		require.Equal(t, http.StatusBadRequest, response.StatusCode, string(body))
		require.Equal(t, "invalid_client", gjson.GetBytes(body, "error").String(), string(body))
		bodies[form.Get("client_id")] = string(body)
	}
	require.Equal(t, bodies["unknown"], bodies["confidential"])
	require.Equal(t, bodies["unknown"], bodies["public"])
	pipeline.TestServer.Close()
	require.Contains(t, logs.String(), "certificate subject attribute but does not use tls_client_auth")
}
