// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientregistration"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// A client registered before its metadata was refused works as it did: it gets
// tokens, and its redirect URIs are accepted.
func TestAnEarlierClientWithRefusedMetadataKeepsWorking(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	registered := register(t, host, `{"grant_types":["authorization_code","client_credentials"],"redirect_uris":["https://app.example/cb"],"scope":"openid api"}`, "")
	require.Equal(t, http.StatusCreated, registered.status, registered.raw)
	clientId := registered.text("client_id")
	stored, err := host.Store.FindClientRegistration(context.Background(), clientId)
	require.NoError(t, err)
	stored.Client.Jwks = `{"keys":[{"kty":"oct","k":"YQ"}]}`
	stored.Client.BackChannelLogoutUri = "/logout"
	for i := range 101 {
		stored.Client.RedirectUris = append(stored.Client.RedirectUris, fmt.Sprintf("https://app.example/cb%d", i))
	}
	_, err = host.Store.UpdateClientRegistration(context.Background(), stored, stored.Revision)
	require.NoError(t, err)

	form := url.Values{"grant_type": {wicket.GrantTypeClientCredentials}, "scope": {"api"}}
	request, err := http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(clientId), url.QueryEscape(registered.text("client_secret")))
	token := send(t, host, request)
	require.Equal(t, http.StatusOK, token.status, token.raw)

	query := url.Values{
		"client_id": {clientId}, "redirect_uri": {"https://app.example/cb100"}, "response_type": {"code"}, "scope": {"openid"},
		"prompt": {"none"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
	}
	request, err = http.NewRequest(http.MethodGet, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsAuthorize+"?"+query.Encode(), nil)
	require.NoError(t, err)
	authorization := send(t, host, request)
	require.True(t, strings.HasPrefix(authorization.header.Get("Location"), "https://app.example/cb100?error=login_required"), authorization.header.Get("Location"))
}

// The option reaches the endpoint through Enable.
func TestTheHostLimitsTheRedirectUris(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		Registration: clientregistration.Options{MaxRedirectUris: 1},
	})
	for uris, want := range map[string]int{
		`["https://app.example/a"]`:                         http.StatusCreated,
		`["https://app.example/a","https://app.example/b"]`: http.StatusBadRequest,
	} {
		r := register(t, host, fmt.Sprintf(`{"redirect_uris":%s}`, uris), "")
		require.Equal(t, want, r.status, r.raw)
	}
}
