// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"reflect"
	"slices"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// optionWithoutEffect is a security setting nothing reads, with what to do
// instead.
type optionWithoutEffect struct{ name, instead string }

// optionsWithoutEffect are those of WicketOptions. They are looked up by name
// so that tests/apigate keeps counting them as unread.
var optionsWithoutEffect = []optionWithoutEffect{
	{"Authentication.CheckSessionCookieDomain", "the cookie of the check session page never carries a Domain attribute; remove the setting"},
	{"Authentication.CoordinateClientLifetimesWithUserSession", revokesNothing},
	{"ValidateTenantOnAuthorization", "no tenant is checked; check it in a validator set with SetCustomAuthorizeRequestValidator, and for device and CIBA requests, which do not reach it, where the user approves them"},
}

// clientOptionsWithoutEffect are those of a client.
var clientOptionsWithoutEffect = []optionWithoutEffect{
	{"CoordinateLifetimeWithUserSession", revokesNothing},
	{"PairWiseSubjectSalt", "every client receives the same sub for a user, so clients can correlate users; the server issues public subject identifiers only"},
}

const revokesNothing = "a logout revokes no refresh token because of it; call SetRevokeOnlineRefreshTokensOnLogout, or revoke the grants in the logout page"

// warnOptionsWithoutEffect names the security settings that are set and do
// nothing, each once and without its value. Clients of a store of the host are
// not known here.
func (c *ServerConfig) warnOptionsWithoutEffect(logger *slog.Logger) {
	const message = "a security setting that has no effect is set"
	bound := c.boundWicketOptions()
	for _, option := range optionsWithoutEffect {
		if slices.ContainsFunc(bound, func(options *config_options.WicketOptions) bool { return turnedOn(options, option.name) }) {
			logger.Warn(message, slog.String("option", "WicketOptions."+option.name), slog.String("instead", option.instead))
		}
	}
	clients := c.Clients()
	for _, option := range clientOptionsWithoutEffect {
		if i := slices.IndexFunc(clients, func(client *storage_models.Client) bool { return turnedOn(client, option.name) }); i >= 0 {
			logger.Warn(message, slog.String("option", "Client."+option.name), slog.String("clientId", clients[i].ClientId), slog.String("instead", option.instead))
		}
	}
	if c.servesBackchannelAuthentication() && slices.ContainsFunc(bound, func(options *config_options.WicketOptions) bool {
		return options.BackchannelAuthentication != nil && !turnedOn(options, "BackchannelAuthentication.Enabled")
	}) {
		logger.Warn(message, slog.String("option", "WicketOptions.BackchannelAuthentication.Enabled"),
			slog.String("instead", "the CIBA endpoint is served although it is false; set Endpoints.EnableBackchannelAuthenticationEndpoint to false"))
	}
	c.warnUserCodes(logger)
}

// warnUserCodes logs which declarations about the CIBA user_code do not hold.
func (c *ServerConfig) warnUserCodes(logger *slog.Logger) {
	if !c.servesBackchannelAuthentication() {
		return
	}
	if slices.ContainsFunc(c.boundWicketOptions(), func(options *config_options.WicketOptions) bool {
		return options.BackchannelAuthentication != nil && options.BackchannelAuthentication.UserCodeParameterSupported
	}) {
		if c.BackchannelAuthenticationUserValidator() == nil {
			logger.Warn("discovery advertises the CIBA user_code, but nothing checks it; check it in a validator set with SetBackchannelAuthenticationUserValidator, or set BackchannelAuthentication.UserCodeParameterSupported to false")
		}
		return
	}
	for _, client := range c.Clients() {
		if client != nil && client.BackchannelUserCodeParameter {
			logger.Warn("Client.BackchannelUserCodeParameter is set while BackchannelAuthentication.UserCodeParameterSupported is false", slog.String("clientId", client.ClientId))
			return
		}
	}
}

// turnedOn reports whether the field at the dotted path, or what it points
// to, is not zero. It is false below a nil pointer.
func turnedOn(options any, path string) bool {
	value := reflect.ValueOf(options)
	for name := range strings.SplitSeq(path, ".") {
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return false
			}
			value = value.Elem()
		}
		value = value.FieldByName(name)
	}
	if value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	return !value.IsZero()
}
