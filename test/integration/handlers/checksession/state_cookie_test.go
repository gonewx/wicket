// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package checksession

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// Without a value for it the response lacks session_state and nothing else.
func TestAuthorizeSucceedsWithoutSessionState(t *testing.T) {
	t.Parallel()

	f := newScene(t, false)
	require.NoError(t, f.Login("alice"))
	response := f.authorize(t, parameters(implicitClient, "redirect_uri", unencodedCallback))
	require.Empty(t, response.Get("error"))
	require.NotContains(t, response, "session_state")
	require.NotEmpty(t, tokenClaims(t, response.Get("id_token"))["sid"])

	response = f.authorize(t, parameters(implicitClient))
	require.NotEmpty(t, response.Get("session_state"))
}

func (f *scene) metadata(t *testing.T, path string) map[string]any {
	t.Helper()
	response, err := http.Get(f.TestServer.URL + path)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	var document map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&document))
	return document
}

func TestDisabledCheckSessionState(t *testing.T) {
	t.Parallel()

	const loginCookie = wicket.DefaultCookieAuthenticationScheme
	for name, revoking := range map[string]bool{"revocation off": false, "revocation on": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, revoking)
			require.NoError(t, f.Login("alice"))
			require.Equal(t, []string{loginCookie, sessionCookieName, stateCookieName}, f.browser.lastWrites())

			f.Options.ServerSideSessions.DisableCheckSessionState = true
			response := f.authorize(t, parameters(implicitClient))
			require.Empty(t, f.browser.lastWrites(), "the matching state cookie is kept")
			require.NotEmpty(t, response.Get("session_state"))
			require.NotEmpty(t, tokenClaims(t, response.Get("id_token"))["sid"])

			require.NoError(t, f.Login("bob"))
			require.Equal(t, []string{loginCookie, sessionCookieName, stateCookieName + " cleared"}, f.browser.lastWrites())
			require.NoError(t, f.Login("bob"))
			require.Equal(t, []string{loginCookie, sessionCookieName}, f.browser.lastWrites())
			f.logout(t)
			require.Contains(t, f.browser.lastWrites(), stateCookieName+" cleared")

			require.False(t, contains(f.page(t), sessionCookieName), "the page is given no cookie name")
			for _, path := range []string{integration_common.DiscoveryEndpoint, wicket.ProtocolRoutePathsAuthorizationServerMetadata} {
				document := f.metadata(t, path)
				require.NotContains(t, document, wicket.DiscoveryCheckSessionIframe)
				for _, key := range []string{
					wicket.DiscoveryFrontChannelLogoutSupported, wicket.DiscoveryFrontChannelLogoutSessionSupported,
					wicket.DiscoveryBackchannelLogoutSupported, wicket.DiscoveryBackchannelLogoutSessionSupported,
				} {
					require.Equal(t, true, document[key], key)
				}
			}
		})
	}
}
