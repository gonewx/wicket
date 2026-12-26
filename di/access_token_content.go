// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/tokenclaims"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// reportClientClaims names the claims static clients add to access tokens and
// those that are left out. The values are not logged.
func (c *ServerConfig) reportClientClaims(logger *slog.Logger) {
	for _, client := range c.Clients() {
		if client == nil {
			continue
		}
		var added, leftOut []string
		for _, claim := range client.Claims {
			switch {
			case claim == nil:
			case claim.Type != "" && tokenclaims.ClientMayName(client.ClientClaimsPrefix+claim.Type):
				added = append(added, client.ClientClaimsPrefix+claim.Type)
			default:
				leftOut = append(leftOut, client.ClientClaimsPrefix+claim.Type)
			}
		}
		if len(added)+len(leftOut) == 0 {
			continue
		}
		logger.Info("Client.Claims is set: access tokens carry these claims of the client",
			slog.String("clientId", client.ClientId), slog.Any("claims", added), slog.Any("leftOut", leftOut),
			slog.Bool("tokensOfUsers", client.AlwaysSendClientClaims && client.ClientClaimsPrefix != ""))
		if client.AlwaysSendClientClaims && client.ClientClaimsPrefix == "" {
			logger.Warn("AlwaysSendClientClaims has no effect while ClientClaimsPrefix is empty: a claim of the client could be taken for one of the user; set a prefix", slog.String("clientId", client.ClientId))
		}
	}
}

// warnTokensWithoutAudience names the static API scopes that alone yield an
// access token without an audience, which RFC 9068 section 2.2 requires. Without
// a client store of the host, only scopes an enabled client may request count.
func (c *ServerConfig) warnTokensWithoutAudience(logger *slog.Logger) {
	bound := c.boundWicketOptions()
	if len(bound) > 0 && !slices.ContainsFunc(bound, func(options *config_options.WicketOptions) bool { return !options.EmitStaticAudienceClaim }) {
		return
	}
	requestable := func(scope string) bool {
		return c.ClientStore() != nil || slices.ContainsFunc(c.Clients(), func(client *storage_models.Client) bool {
			return client != nil && client.Enabled && slices.Contains(client.AllowedScopes, scope)
		})
	}
	var scopes []string
	for _, scope := range c.ApiScopes() {
		if scope == nil || scope.Resource == nil || !scope.Enabled || !requestable(scope.Name) {
			continue
		}
		if !slices.ContainsFunc(c.ApiResources(), func(resource *storage_models.ApiResource) bool {
			return resource != nil && resource.Resource != nil && resource.Enabled && slices.Contains(resource.Scopes, scope.Name)
		}) {
			scopes = append(scopes, scope.Name)
		}
	}
	if len(scopes) > 0 {
		logger.Warn("these API scopes belong to no API resource: an access token for them alone has no aud claim, so a resource server cannot tell whether the token is meant for it; list them in an ApiResource, or set EmitStaticAudienceClaim",
			slog.Any("scopes", scopes))
	}
}
