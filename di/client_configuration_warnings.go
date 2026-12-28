// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"

	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// warnInvalidClients names the static clients whose configuration the server
// refuses whenever a request names them. It asks the validator the requests
// meet, so the two cannot disagree. Clients of a store of the host are not
// known here, and a client that is switched off is refused anyway.
func (c *ServerConfig) warnInvalidClients(logger *slog.Logger) {
	validator := validators_impl.NewClientConfigurationValidator(c)
	for _, client := range c.Clients() {
		if client == nil || !client.Enabled {
			continue
		}
		validation := validators_contexts.NewClientConfigurationValidationContext(client)
		validator.Validate(validation)
		if !validation.IsValid {
			logger.Warn("the configuration of a client is invalid: every request that names it is refused",
				slog.String("clientId", client.ClientId), slog.String("reason", validation.ErrorMessage))
		}
	}
}
