// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"net/http"
	"slices"

	"github.com/gonewx/wicket/internal/sessionstate"
)

// warnCheckSessionState names the settings with which the check session page
// is served but does not work, or not for every relying party.
func (c *ServerConfig) warnCheckSessionState(logger *slog.Logger) {
	c.highSecurityProfileOptionsMu.Lock()
	bound := slices.Clone(c.highSecurityProfileOptions)
	c.highSecurityProfileOptionsMu.Unlock()
	for _, options := range bound {
		if options == nil || options.ServerSideSessions == nil || options.Authentication == nil || options.Endpoints == nil {
			continue
		}
		sessions := options.ServerSideSessions
		if !sessions.Enabled || sessions.DisableCheckSessionState || !options.Endpoints.EnableCheckSessionEndpoint {
			continue
		}
		cookie := sessionstate.NewCookie(options)
		if !cookie.NameValid() {
			logger.Warn("the check session page is not available: Authentication.CheckSessionCookieName is not a valid cookie name", slog.String("name", cookie.Name()))
			continue
		}
		if sessions.CookieSecure {
			continue
		}
		mode := options.Authentication.CheckSessionCookieSameSiteMode
		switch {
		// The zero value writes the session cookie with None as well.
		case sessions.CookieSameSite == http.SameSiteNoneMode || sessions.CookieSameSite == 0:
			logger.Warn("browsers reject the session cookie: ServerSideSessions.CookieSameSite is None while CookieSecure is off")
		case cookie.SameSite() == http.SameSiteLaxMode && mode != http.SameSiteLaxMode:
			logger.Warn("the check session state cookie is written with SameSite=Lax: ServerSideSessions.CookieSecure is off, and browsers reject SameSite=None without Secure; relying parties on another site only receive \"error\" from the check session page, so use this for local development only")
		}
	}
}
