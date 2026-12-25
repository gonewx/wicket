// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func metadataWithRedirectUri(t *testing.T, clientId, uri string) string {
	t.Helper()
	metadata := map[string]any{"redirect_uris": []string{uri}, "scope": "openid"}
	if clientId != "" {
		metadata["client_id"] = clientId
	}
	encoded, err := json.Marshal(metadata)
	require.NoError(t, err)
	return string(encoded)
}

// authorizationAccepted reports whether the authorization endpoint accepts
// redirect for the client: it then sends the user to the login page, else to
// the error page.
func authorizationAccepted(t *testing.T, host *integration_common.ClientRegistrationHost, clientId, redirect string) bool {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id":             {clientId},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	request, err := http.NewRequest(http.MethodGet, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsAuthorize+"?"+query.Encode(), nil)
	require.NoError(t, err)
	r := send(t, host, request)
	location, err := url.Parse(r.header.Get("Location"))
	require.NoError(t, err)
	return location.Path == wicket.UIConstantsDefaultRoutePathsLogin
}

// TestLoopbackRedirectUris: a loopback address that can be registered is
// accepted by the authorization endpoint, on any port when it is an IP
// address; one that cannot be registered is not accepted in its place.
func TestLoopbackRedirectUris(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	clients := map[string]string{}
	for _, tc := range []struct {
		host    string
		anyPort bool
	}{
		{"127.0.0.1", true},
		{"[::1]", true},
		{"localhost", false},
	} {
		for _, port := range []string{"", ":8080"} {
			uri := "http://" + tc.host + port + "/cb"
			registered := register(t, host, metadataWithRedirectUri(t, "", uri), "")
			require.Equal(t, http.StatusCreated, registered.status, registered.raw)
			clientId := registered.text("client_id")
			clients[uri] = clientId
			require.True(t, authorizationAccepted(t, host, clientId, uri), uri)
			for _, other := range []string{"http://" + tc.host + ":51004/cb", "http://" + tc.host + ":65535/cb"} {
				require.Equal(t, tc.anyPort, authorizationAccepted(t, host, clientId, other), "%s for %s", other, uri)
			}
		}
	}

	for _, other := range []string{
		"127.0.0.2", "127.1", "127.0.0.1.", "localhost.", "app.localhost", "[0:0:0:0:0:0:0:1]", "[::01]", "[::ffff:127.0.0.1]",
		"user@127.0.0.1", "@127.0.0.1", "user@[::1]", "127.0.0.1.app.example", "app.example",
	} {
		for _, port := range []string{"", ":51004"} {
			uri := "http://" + other + port + "/cb"
			refused := register(t, host, metadataWithRedirectUri(t, "", uri), "")
			require.Equal(t, http.StatusBadRequest, refused.status, "%s: %s", uri, refused.raw)
			require.Equal(t, "invalid_redirect_uri", refused.field("error"), uri)
			for registered, clientId := range clients {
				require.False(t, authorizationAccepted(t, host, clientId, uri), "%s for %s", uri, registered)
			}
		}
	}
}

// TestEarlierRedirectUrisKeepWorking: an address registered before the host
// was checked stays usable until the client sends its next update, which has
// to replace it.
func TestEarlierRedirectUrisKeepWorking(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	for _, earlier := range []string{"http://app.example/cb", "http://127.0.0.2/cb", "https://user@app.example/cb"} {
		registered := register(t, host, metadataWithRedirectUri(t, "", "https://app.example/cb"), "")
		require.Equal(t, http.StatusCreated, registered.status, registered.raw)
		clientId, token := registered.text("client_id"), registered.text("registration_access_token")
		stored, err := host.Store.FindClientRegistration(context.Background(), clientId)
		require.NoError(t, err)
		stored.Client.RedirectUris = []string{earlier}
		_, err = host.Store.UpdateClientRegistration(context.Background(), stored, stored.Revision)
		require.NoError(t, err)

		require.True(t, authorizationAccepted(t, host, clientId, earlier), earlier)
		refused := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token, metadataWithRedirectUri(t, clientId, earlier)))
		require.Equal(t, http.StatusBadRequest, refused.status, refused.raw)
		require.Equal(t, "invalid_redirect_uri", refused.field("error"))
		require.True(t, authorizationAccepted(t, host, clientId, earlier), earlier)

		updated := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token, metadataWithRedirectUri(t, clientId, "https://app.example/new")))
		require.Equal(t, http.StatusOK, updated.status, updated.raw)
		require.True(t, authorizationAccepted(t, host, clientId, "https://app.example/new"))
		require.False(t, authorizationAccepted(t, host, clientId, earlier), earlier)
	}
}
