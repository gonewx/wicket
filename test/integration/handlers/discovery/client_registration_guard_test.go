// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package discovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func fetchServedDocument(t *testing.T, server *httptest.Server, path string) map[string]any {
	t.Helper()

	response, err := server.Client().Get(server.URL + path)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)

	var document map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&document))
	return document
}

// The test pipeline cannot inject a client registration store, so the
// assembly with dynamic client registration enabled is built by the client
// registration host and judged by the same guard.
func TestDiscoveryAdvertisementMatchesAClientRegistrationAssembly(t *testing.T) {
	t.Parallel()

	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	scope := host.Root.CreateScope()
	t.Cleanup(func() { _ = scope.Close() })

	configuration := fetchServedDocument(t, host.TestServer, integration_common.DiscoveryEndpoint)
	metadata := fetchServedDocument(t, host.TestServer, wicket.ProtocolRoutePathsAuthorizationServerMetadata)

	t.Run("both documents carry the same keys and values", func(t *testing.T) {
		assertDocumentsAgree(t, configuration, metadata)
	})

	documents := []struct {
		name     string
		document map[string]any
	}{
		{name: "openid configuration", document: configuration},
		{name: "authorization server metadata", document: metadata},
	}
	for _, document := range documents {
		t.Run(document.name, func(t *testing.T) {
			guard := &advertisementGuard{
				root:       host.Root,
				wicket:     host.Options,
				testServer: host.TestServer,
				scope:      scope,
				document:   document.document,
			}

			t.Run("the registration endpoint is advertised", func(t *testing.T) {
				require.Equal(t, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsClientRegistration, document.document[wicket.DiscoveryRegistrationEndpoint])
			})
			t.Run("every advertised endpoint is routed", func(t *testing.T) {
				assertEndpointsRouted(t, guard)
			})
			t.Run("every advertised capability has evidence", func(t *testing.T) {
				assertCapabilitiesBacked(t, guard)
			})
			t.Run("advertised lists agree with the assembly", func(t *testing.T) {
				assertListsConsistent(t, guard)
			})
			t.Run("every registered route is advertised", func(t *testing.T) {
				assertRegisteredRoutesAdvertised(t, guard)
			})
		})
	}
}
