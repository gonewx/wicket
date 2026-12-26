// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"net/url"
	"strings"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/validators"
)

// EnableCors lets browsers read the responses of the endpoints listed in
// WicketOptions.Cors.CorsPaths from pages of other origins. An origin is
// allowed when an enabled client with a valid configuration lists it in
// AllowedCorsOrigins. It is off by default. Do not enable it together with a
// CORS layer of your own in front of the server.
//
// Freeze reads WicketOptions.Cors once and panics when CorsPaths is empty or
// names a path that cannot be opened, such as the authorization endpoint, and
// when PreflightCacheDuration is negative. EnableCors panics after Freeze.
//
// The clients of SetClients and SetClientsProvider are indexed by origin once
// per slice. When anything changes while the server runs, the provider has to
// return another slice, with new objects for the clients that changed. Changing
// a slice or a client in use is not supported. A provider should return the
// same slice until something changes, since every other one is indexed anew.
func (c *ServerConfig) EnableCors() {
	c.mustBeMutable("EnableCors")
	c.corsEnabled = true
}

// CorsEnabled reports whether EnableCors was called.
func (c *ServerConfig) CorsEnabled() bool { return c != nil && c.corsEnabled }

func (c *ServerConfig) buildCrossOriginAccess() {
	if !c.CorsEnabled() {
		return
	}
	bound := c.boundWicketOptions()
	if len(bound) == 0 {
		bound = append(bound, config_options.NewWicketOptions())
	}
	for _, options := range bound {
		access, err := hosting.NewCrossOriginAccess(options, c.originAllowed)
		if err != nil {
			panic("EnableCors: " + err.Error())
		}
		c.crossOriginAccess = access
	}
}

func (c *ServerConfig) originAllowed(ctx context.Context, scope godi.Provider, origin string) bool {
	return newCorsPolicyService(c,
		godi.GetRequired[validators.ClientConfigurationValidator](scope),
		godi.GetRequired[*slog.Logger](scope),
	).IsOriginAllowedContext(ctx, origin)
}

// warnCorsOrigins names the static clients whose AllowedCorsOrigins cannot
// have an effect.
func (c *ServerConfig) warnCorsOrigins(logger *slog.Logger) {
	reported := false
	for _, client := range c.Clients() {
		if client == nil {
			continue
		}
		for _, origin := range client.AllowedCorsOrigins {
			switch {
			case !c.CorsEnabled():
				if !reported {
					logger.Info("AllowedCorsOrigins has no effect in the server while CORS is off; call EnableCors, unless a layer in front of the server answers CORS requests", slog.String("clientId", client.ClientId))
				}
				reported = true
			case !serializedOrigin(origin):
				logger.Warn("AllowedCorsOrigins holds a value no browser sends; write scheme, host and a port other than the default one, in lower case and without a path", slog.String("clientId", client.ClientId), slog.String("origin", origin))
			}
		}
	}
}

// serializedOrigin reports whether origin has the form a browser sends.
func serializedOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" || strings.Contains(origin, "*") {
		return false
	}
	if parsed.Scheme == "https" && parsed.Port() == "443" || parsed.Scheme == "http" && parsed.Port() == "80" {
		return false
	}
	for _, r := range origin {
		if r > 127 {
			return false
		}
	}
	return origin == strings.ToLower(parsed.Scheme+"://"+parsed.Host) && !strings.HasSuffix(origin, ":")
}
