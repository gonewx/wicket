// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/cibaping"
)

// DeclareBackchannelAuthenticationDecisionsNotified declares that the host
// approves and denies CIBA requests through
// services.BackchannelAuthenticationDecisionService, or calls the notification
// service itself after writing a decision to the store. Without it, Freeze logs
// a warning while the ping delivery mode is allowed, because the clients would
// not learn of a decision written directly to the store.
//
// It only silences that warning and has no effect while ping is not allowed. It
// must be called before Freeze.
func (c *ServerConfig) DeclareBackchannelAuthenticationDecisionsNotified() {
	c.mustBeMutable("DeclareBackchannelAuthenticationDecisionsNotified")
	c.backchannelAuthenticationDecisionsNotified = true
}

// BackchannelAuthenticationDecisionsNotified reports whether
// DeclareBackchannelAuthenticationDecisionsNotified was called.
func (c *ServerConfig) BackchannelAuthenticationDecisionsNotified() bool {
	return c != nil && c.backchannelAuthenticationDecisionsNotified
}

// warnBackchannelAuthenticationDelivery logs what keeps CIBA requests from
// being accepted or their clients from being notified, each at most once. It
// looks at every bound WicketOptions value that leaves the backchannel
// authentication endpoint on.
func (c *ServerConfig) warnBackchannelAuthenticationDelivery(logger *slog.Logger) {
	var withoutMode, ping bool
	var unsupported []string
	for _, options := range c.backchannelAuthenticationOptions() {
		modes := options.EffectiveDeliveryModes()
		withoutMode = withoutMode || len(modes) == 0
		ping = ping || slices.Contains(modes, wicket.BackchannelTokenDeliveryModesPing)
		if options == nil {
			continue
		}
		for _, mode := range options.AllowedDeliveryModes {
			if !slices.Contains(modes, mode) && !slices.Contains(unsupported, mode) {
				unsupported = append(unsupported, mode)
			}
		}
	}
	if withoutMode {
		logger.Warn("BackchannelAuthentication.AllowedDeliveryModes holds no supported delivery mode: every CIBA request is refused and discovery does not advertise CIBA; allow poll or ping, or switch the endpoint off")
	}
	if len(unsupported) > 0 {
		logger.Warn("BackchannelAuthentication.AllowedDeliveryModes holds unsupported CIBA delivery modes, which have no effect; poll and ping are supported",
			slog.Any("modes", unsupported))
	}
	if !ping {
		return
	}
	var clientIds []string
	for _, client := range c.Clients() {
		if client != nil && client.BackchannelTokenDeliveryMode == wicket.BackchannelTokenDeliveryModesPing &&
			slices.Contains(client.AllowedGrantTypes(), wicket.GrantTypeBackchannelAuthentication) &&
			!cibaping.ValidEndpoint(client.ClientNotificationEndpoint) {
			clientIds = append(clientIds, client.ClientId)
		}
	}
	if len(clientIds) > 0 {
		logger.Warn("the CIBA requests of these ping clients are refused because their ClientNotificationEndpoint is not an absolute https URL",
			slog.Any("clientIds", clientIds))
	}
	if !c.BackchannelAuthenticationDecisionsNotified() {
		logger.Warn("the CIBA ping delivery mode is allowed, but clients may not be notified of decisions: approve and deny requests through BackchannelAuthenticationDecisionService, or call Notify after writing a decision to the store, then call DeclareBackchannelAuthenticationDecisionsNotified")
	}
}

// backchannelAuthenticationOptions returns the CIBA options of the bound
// WicketOptions values that leave the backchannel authentication endpoint on.
func (c *ServerConfig) backchannelAuthenticationOptions() []*config_options.BackchannelAuthenticationOptions {
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	var bound []*config_options.BackchannelAuthenticationOptions
	for _, options := range c.highSecurityProfileOptions {
		if options != nil && options.Endpoints != nil && options.Endpoints.EnableBackchannelAuthenticationEndpoint {
			bound = append(bound, options.BackchannelAuthentication)
		}
	}
	return bound
}
