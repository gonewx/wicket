// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"github.com/gonewx/godi"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/internal/loginhandlers"
)

// registerExternalLogins connects the logins that the host adds to the server
// configuration with the options and the handlers of the container. The
// container is built before the host adds them, so the registrations read the
// configuration when options or a handler are made.
func registerExternalLogins() {
	var r godi.Registry

	godi.AddSingletonFactory[optspkg.ConfigureOptions[*google.Options]](&r, func(p godi.Provider) optspkg.ConfigureOptions[*google.Options] {
		return googleLoginOptions{godi.GetRequired[*ServerConfig](p)}
	})
	godi.AddSingletonFactory[optspkg.ConfigureOptions[*facebook.Options]](&r, func(p godi.Provider) optspkg.ConfigureOptions[*facebook.Options] {
		return facebookLoginOptions{godi.GetRequired[*ServerConfig](p)}
	})
	godi.AddSingletonFactory[optspkg.ConfigureOptions[*oauthcore.Options]](&r, func(p godi.Provider) optspkg.ConfigureOptions[*oauthcore.Options] {
		return oauthLoginOptions{godi.GetRequired[*ServerConfig](p)}
	})
	godi.AddSingletonFactory[optspkg.PostConfigureOptions[*oauthcore.Options]](&r, func(p godi.Provider) optspkg.PostConfigureOptions[*oauthcore.Options] {
		return oauthLoginDefaults{
			login: oauthLoginOptions{godi.GetRequired[*ServerConfig](p)},
			fill:  oauthcore.NewPostConfigureOptions[*oauthcore.Options](godi.GetRequired[dp.DataProtectionProvider](p)),
		}
	})
	godi.AddSingletonFactory[optspkg.ValidateOptions[*oauthcore.Options]](&r, func(p godi.Provider) optspkg.ValidateOptions[*oauthcore.Options] {
		return oauthLoginOptions{godi.GetRequired[*ServerConfig](p)}
	})
	// Building the source also gives the server configuration what Freeze
	// needs to check the logins and to register their schemes.
	godi.AddSingletonFactory[loginhandlers.LoginHandlerSource](&r, func(p godi.Provider) loginhandlers.LoginHandlerSource {
		config := godi.GetRequired[*ServerConfig](p)
		config.externalLoginContainer = &externalLoginContainer{
			schemes:   godi.GetRequired[*authcore.SchemeProvider](p),
			endpoints: godi.GetServices[*hosting.Endpoint](p),
			google:    godi.GetRequired[optspkg.OptionsFactory[*google.Options]](p),
			facebook:  godi.GetRequired[optspkg.OptionsFactory[*facebook.Options]](p),
			oauth:     godi.GetRequired[optspkg.OptionsFactory[*oauthcore.Options]](p),
		}
		return externalLoginSource{config}
	})
}
