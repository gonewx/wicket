// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/utils"
)

// ServeClientRegistration records that the assembly serves dynamic client
// registration (RFC 7591). The handler then advertises the client
// registration endpoint, see settleClientRegistrationAdvertisement.
func (h *DiscoveryHandler) ServeClientRegistration() {
	h.servesClientRegistration = true
}

// settleClientRegistrationAdvertisement writes the registration endpoint
// entry of the filtered document while dynamic client registration is
// served and its route is registered; the endpoint URL then replaces any
// custom entry of the same name. Otherwise the document is left as it is,
// so a registration endpoint the host advertises through its custom entries
// stays advertised.
func settleClientRegistrationAdvertisement(document map[string]any, baseUrl string, assembly discoveryAssembly, served bool) {
	endpointPath := utils.EnsureLeadingSlash(wicket.ProtocolRoutePathsClientRegistration)
	if !served || !assembly.hasEndpointPath(endpointPath) {
		return
	}
	document[wicket.DiscoveryRegistrationEndpoint] = utils.RemoveTrailingSlash(baseUrl) + endpointPath
}
