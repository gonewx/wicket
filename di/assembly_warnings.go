// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
)

// warnIncompleteAssembly names the settings without which the assembled server
// starts but cannot serve its clients. They are warnings, not failures: a host
// may serve only the endpoints that work without them.
func (c *ServerConfig) warnIncompleteAssembly(logger *slog.Logger, managedKeys bool) {
	if !managedKeys {
		switch {
		case c.signsWithoutCredential(managedKeys):
			logger.Warn("no signing credential configured: no JWT can be issued, and the receipts of users sent to the login page are signed with a key of this process, which a restart or another instance does not know; call SetSigningCredentialStores and SetValidationKeysStores")
		case c.validationKeysStoresProvider == nil:
			logger.Warn("no validation key configured: the key set document is empty and the server refuses its own tokens; call SetValidationKeysStores")
		}
	}

	c.highSecurityProfileOptionsMu.Lock()
	bound := slices.Clone(c.highSecurityProfileOptions)
	c.highSecurityProfileOptionsMu.Unlock()
	noLoginUrl := slices.ContainsFunc(bound, func(options *config_options.WicketOptions) bool {
		return options != nil && options.UserInteraction != nil && options.UserInteraction.LoginUrl == ""
	})
	if !noLoginUrl {
		return
	}
	for _, client := range c.Clients() {
		if client == nil {
			continue
		}
		for _, grantType := range client.AllowedGrantTypes() {
			if slices.Contains(wicket.AllowedGrantTypesForAuthorizeEndpoint, grantType) {
				logger.Warn("UserInteraction.LoginUrl is empty: users of the authorize endpoint cannot be sent to a login page", slog.String("clientId", client.ClientId))
				return
			}
		}
	}
}
