// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// This file holds the user session factory the core registration uses
// (registerCore in dsl_core.go); container_gen.go calls it at runtime.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/auth"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
)

// revokingUserSessionFromProvider builds the user session. The core
// registration uses it as the only registration of services.UserSession, so
// the typed accessors of the root and of a scope, the resolution by type and
// every registration of the type yield the same assembly: one that revokes
// the grants of a browser session once another subject signs in on it, when
// the host declared it. The revocation declaration is read here, per
// resolution, because the host declares it after the container is built;
// the stores and the session cookie protector are resolved only when it is
// declared. A declared revocation without a usable session cookie protector
// panics, whether or not Freeze was called.
func revokingUserSessionFromProvider(p godi.Provider) services.UserSession {
	session := services_impl.NewUserSession(
		godi.GetRequired[accessor.HttpContextAccessor](p),
		godi.GetRequired[auth.HandlerProvider](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[services.SystemClock](p),
		services_impl.NewServerUrlsFromAccessorWithOptions(godi.GetRequired[accessor.HttpContextAccessor](p), godi.GetRequired[*config_options.WicketOptions](p)),
		godi.GetRequired[*slog.Logger](p),
		godi.GetRequired[auth.SchemeProvider](p),
		godi.GetRequired[sessionpkg.Store](p),
	)
	if cfg := godi.GetRequired[*ServerConfig](p); cfg.RevokeGrantsOnSessionSubjectChange() {
		protector, err := cfg.sessionCookieProtectorForFeature()
		if err != nil {
			panic(err.Error())
		}
		session.SetSessionGrantRevoker(services_impl.NewSessionGrantRevoker(
			godi.GetRequired[storage.AuthorizationCodeStore](p),
			godi.GetRequired[storage.DeviceFlowStore](p),
			godi.GetRequired[storage.RefreshTokenStore](p),
			godi.GetRequired[storage.ReferenceTokenStore](p),
			godi.GetRequired[storage.PersistedGrantStore](p),
			godi.GetRequired[*slog.Logger](p),
		), protector)
	}
	return session
}
