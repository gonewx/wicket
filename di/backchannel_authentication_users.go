// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// AllowLoginHintAsSubject declares that the default user validator of CIBA
// requests takes the login_hint for the subject, without verifying it beyond
// ProfileService.IsActive, as wicket did up to v0.19.0. An id_token_hint still
// has to be a valid identity token, and a login_hint_token is still refused.
//
// It is meant for the transition only, and only for a host whose clients send
// its own user identifier as the login_hint: set a validator of your own with
// SetBackchannelAuthenticationUserValidator, then remove the call. While it is
// declared, an authenticated client can learn which users exist if IsActive
// looks the user up. It has no effect on a validator set by the host. Freeze
// logs a warning while it is declared. It must be called before Freeze.
func (c *ServerConfig) AllowLoginHintAsSubject() {
	c.mustBeMutable("AllowLoginHintAsSubject")
	c.loginHintAsSubjectAllowed = true
}

// LoginHintAsSubjectAllowed reports whether AllowLoginHintAsSubject was called.
func (c *ServerConfig) LoginHintAsSubjectAllowed() bool {
	return c != nil && c.loginHintAsSubjectAllowed
}

// backchannelAuthenticationUserValidatorFromProvider returns the user validator
// of the host, or the default one.
func backchannelAuthenticationUserValidatorFromProvider(p godi.Provider) validators.BackchannelAuthenticationUserValidator {
	config := godi.GetRequired[*ServerConfig](p)
	if override := config.BackchannelAuthenticationUserValidator(); override != nil {
		return override
	}
	return validators_impl.NewBackchannelAuthenticationUserValidator(
		godi.GetRequired[validators.TokenValidator](p),
		godi.GetRequired[services.ProfileService](p),
		config.LoginHintAsSubjectAllowed(),
		godi.GetRequired[*slog.Logger](p),
	)
}

// warnBackchannelAuthenticationUsers logs which hints of a CIBA request the
// server understands where that is likely to surprise the host.
func (c *ServerConfig) warnBackchannelAuthenticationUsers(logger *slog.Logger) {
	overridden := c.BackchannelAuthenticationUserValidator() != nil
	if c.LoginHintAsSubjectAllowed() {
		if overridden {
			logger.Warn("AllowLoginHintAsSubject has no effect because a user validator is set with SetBackchannelAuthenticationUserValidator; remove AllowLoginHintAsSubject")
			return
		}
		logger.Warn("the login_hint of a CIBA request is taken for the user without verification, and a client may learn from the answers which users exist; this is for the transition only: call SetBackchannelAuthenticationUserValidator, then remove AllowLoginHintAsSubject")
		return
	}
	if overridden || !c.servesBackchannelAuthentication() {
		return
	}
	for _, client := range c.Clients() {
		if client != nil && slices.Contains(client.AllowedGrantTypes(), wicket.GrantTypeBackchannelAuthentication) {
			logger.Warn("CIBA requests are accepted with an id_token_hint only, and any other hint is answered with unknown_user_id; call SetBackchannelAuthenticationUserValidator to resolve login_hint or login_hint_token",
				slog.String("clientId", client.ClientId))
			return
		}
	}
}

// servesBackchannelAuthentication reports whether a bound WicketOptions value
// leaves the backchannel authentication endpoint on.
func (c *ServerConfig) servesBackchannelAuthentication() bool {
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	return slices.ContainsFunc(c.highSecurityProfileOptions, func(options *config_options.WicketOptions) bool {
		return options != nil && options.Endpoints != nil && options.Endpoints.EnableBackchannelAuthenticationEndpoint
	})
}
