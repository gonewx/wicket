// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package discovery

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// The page is of no use to a relying party that never receives session_state,
// or while it answers every message with error, so it is then not advertised,
// whatever the host puts in the custom entries.
func TestCheckSessionIframeIsAdvertisedOnlyWhenUsable(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		configure  func(*config_options.WicketOptions)
		advertised bool
	}{
		"sessions on":        {func(o *config_options.WicketOptions) { o.ServerSideSessions.Enabled = true }, true},
		"sessions off":       {func(*config_options.WicketOptions) {}, false},
		"no session options": {func(o *config_options.WicketOptions) { o.ServerSideSessions = nil }, false},
		"disabled": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.Enabled = true
			o.ServerSideSessions.DisableCheckSessionState = true
		}, false},
	} {
		for entry, value := range map[string]any{
			"no custom entry": nil,
			"local path":      "~/" + wicket.ProtocolRoutePathsCheckSession,
			"external":        "https://elsewhere.example/checksession",
			"not a string":    true,
		} {
			t.Run(name+", "+entry, func(t *testing.T) {
				t.Parallel()
				pipeline := integration_common.NewWicketPipeline()
				pipeline.Initialize()
				t.Cleanup(pipeline.TestServer.Close)
				tc.configure(pipeline.Options)
				if value != nil {
					pipeline.Options.Discovery.CustomEntries[wicket.DiscoveryCheckSessionIframe] = value
				}
				for document, got := range map[string]map[string]any{
					"openid configuration":          fetchDiscoveryDocument(t, pipeline),
					"authorization server metadata": fetchMetadataDocument(t, pipeline, wicket.ProtocolRoutePathsAuthorizationServerMetadata),
				} {
					if !tc.advertised {
						require.NotContains(t, got, wicket.DiscoveryCheckSessionIframe, document)
						continue
					}
					require.Equal(t, pipeline.TestServer.URL+"/"+wicket.ProtocolRoutePathsCheckSession, got[wicket.DiscoveryCheckSessionIframe], document)
				}
			})
		}
	}
}
