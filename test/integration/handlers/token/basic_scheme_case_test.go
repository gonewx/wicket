// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package token

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// postTokenWithAuthorization sends a client_credentials request whose client
// authenticates through the given Authorization header value.
func postTokenWithAuthorization(t *testing.T, pipeline *integration_common.WicketPipeline, authorization string) (*http.Response, string) {
	t.Helper()

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope_name}}
	request, err := http.NewRequest(http.MethodPost, pipeline.TestServer.URL+integration_common.TokenEndpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", authorization)

	response, err := pipeline.BackChannelClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response, string(body)
}

// RFC 9110 §11.1: the authentication scheme name is case-insensitive, so a
// lowercase "basic" header authenticates the client like "Basic" does.
func TestTokenBasicSchemeNameIsCaseInsensitive(t *testing.T) {
	encode := func(secret string) string {
		return base64.StdEncoding.EncodeToString([]byte(client_id + ":" + secret))
	}

	t.Run("wrong secret is invalid_client with a Basic challenge", func(t *testing.T) {
		a := require.New(t)
		pipeline := newTokenPipeline()

		response, body := postTokenWithAuthorization(t, pipeline, "basic "+encode("wrong"))

		a.Equal(http.StatusUnauthorized, response.StatusCode)
		a.Equal(`Basic realm="wicket"`, response.Header.Get("WWW-Authenticate"))
		a.Equal("invalid_client", gjson.Get(body, "error").String())
	})

	t.Run("correct secret authenticates the client", func(t *testing.T) {
		a := require.New(t)
		pipeline := newTokenPipeline()

		response, body := postTokenWithAuthorization(t, pipeline, "basic "+encode(client_secret))

		a.Equal(http.StatusOK, response.StatusCode, body)
		a.NotEqual("invalid_client", gjson.Get(body, "error").String())
		a.NotEqual("invalid_request", gjson.Get(body, "error").String())
		a.NotEmpty(gjson.Get(body, "access_token").String())
	})
}
