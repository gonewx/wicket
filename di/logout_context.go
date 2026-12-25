// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
)

// newInteractionService builds the interaction service together with what its
// logout context is verified with.
func newInteractionService(
	p godi.Provider,
	clock services.SystemClock,
	logout storage.MessageStore[messages.LogoutMessage],
	errors storage.MessageStore[messages.ErrorMessage],
	consentStore storage.ConsentMessageStore,
	user services.UserSession,
	parser *services_impl.ReturnUrlParser,
	urls services.ServerUrls,
	notifications storage.MessageStore[models_contexts.LogoutNotificationContext],
) *services_impl.InteractionService {
	service := services_impl.NewInteractionService(clock, logout, errors, consentStore, user, parser, urls, notifications)
	sessions := godi.GetRequired[*config_options.WicketOptions](p).ServerSideSessions
	service.SetLogoutContextChecks(services_impl.LogoutContextChecks{
		Clients:      godi.GetRequired[storage.ClientStore](p),
		RedirectUris: godi.GetRequired[validators.RedirectUriValidator](p),
		// Before Freeze the binding only encodes, even when data protection
		// is declared.
		MessagesProtected:  godi.GetRequired[*ServerConfig](p).activeDataProtectionProvider() != nil,
		ServerSideSessions: sessions != nil && sessions.Enabled,
		Logger:             godi.GetRequired[*slog.Logger](p),
	})
	return service
}
