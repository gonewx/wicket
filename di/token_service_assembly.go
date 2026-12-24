// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
)

// tokenServiceFromProvider builds the token service and installs the
// container's handle generator, from which reference token handles are drawn
// as the refresh token and device flow code services draw theirs.
func tokenServiceFromProvider(p godi.Provider) services.TokenService {
	service := services_impl.NewTokenService(
		godi.GetRequired[services.ClaimsService](p),
		godi.GetRequired[storage.ReferenceTokenStore](p),
		godi.GetRequired[services.TokenCreationService](p),
		godi.GetRequired[services.SystemClock](p),
		godi.GetRequired[services.KeyMaterialService](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
		requestFromProvider(p),
		accessTokenConfirmationFromProvider(p),
	)
	service.SetUnscopedClaims(godi.GetRequired[*ServerConfig](p).UnscopedTokenClaimsAllowed())
	service.SetHandleGenerationService(godi.GetRequired[services.HandleGenerationService](p))
	return service
}
