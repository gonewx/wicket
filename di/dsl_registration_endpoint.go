// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
)

// registerClientRegistration wires the client registration endpoint (RFC
// 7591). The route is a singleton built with the root container, before the
// host can enable the feature, so its handler function reads the declaration
// on every request and yields no handler while the feature is not enabled.
func registerClientRegistration() {
	var r godi.Registry

	godi.AddSingletonFactory[*hosting.Endpoint](&r, func(p godi.Provider) *hosting.Endpoint {
		return newEndpoint(wicket.EndpointNamesClientRegistration, wicket.ProtocolRoutePathsClientRegistration, clientRegistrationEndpointHandler)
	})
}

// clientRegistrationEndpointHandler serves the client registration route
// while dynamic client registration is enabled and yields no handler
// otherwise, so the request falls through as if the route were not
// registered. It fails when the enabled feature cannot be served.
func clientRegistrationEndpointHandler(p godi.Provider) (hosting.EndpointHandler, error) {
	cfg := godi.GetRequired[*ServerConfig](p)
	if !cfg.ClientRegistrationEnabled() {
		return nil, nil
	}
	var validation *config_options.ValidationOptions
	if options := godi.GetRequired[*config_options.WicketOptions](p); options != nil {
		validation = options.Validation
	}
	return cfg.clientRegistrationHandler(ClientRegistrationServices{
		Validator:                  godi.GetRequired[validators.ClientConfigurationValidator](p),
		HighSecurityProfileEnabled: cfg.HighSecurityProfileEnabled(),
		Clock:                      godi.GetRequired[services.SystemClock](p),
		BaseUrl:                    utils.RemoveTrailingSlash(godi.GetRequired[services.ServerUrls](p).BaseUrl()),
		Logger:                     godi.GetRequired[*slog.Logger](p),
		GrantRevoker: services_impl.NewClientGrantRevoker(
			godi.GetRequired[storage.AuthorizationCodeStore](p),
			godi.GetRequired[storage.RefreshTokenStore](p),
			godi.GetRequired[storage.ReferenceTokenStore](p),
			godi.GetRequired[storage.UserConsentStore](p),
			godi.GetRequired[storage.PersistedGrantStore](p),
			godi.GetRequired[*slog.Logger](p),
		),
		Validation: validation,
	})
}
