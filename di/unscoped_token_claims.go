// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import "log/slog"

// AllowUnscopedTokenClaims declares that every access token and identity token
// carries all claims of the signed-in user, whatever scopes were granted, as
// wicket did up to v0.17.0. The claims service is then not asked, and tokens
// issued from a refresh token keep every saved claim. The declaration holds
// for the whole server.
//
// It is meant for the transition only: register the claims resource servers
// and clients need in the UserClaims of the API resources, API scopes and
// identity resources, then remove the call. Freeze logs a warning while it is
// declared. It must be called before Freeze.
func (c *ServerConfig) AllowUnscopedTokenClaims() {
	c.mustBeMutable("AllowUnscopedTokenClaims")
	c.unscopedTokenClaimsAllowed = true
}

// UnscopedTokenClaimsAllowed reports whether AllowUnscopedTokenClaims was
// called.
func (c *ServerConfig) UnscopedTokenClaimsAllowed() bool {
	return c != nil && c.unscopedTokenClaimsAllowed
}

func (c *ServerConfig) warnUnscopedTokenClaims(logger *slog.Logger) {
	if c.UnscopedTokenClaimsAllowed() {
		logger.Warn("every token carries all claims of the signed-in user, whatever scopes were granted; this is for the transition only: register the claims needed in UserClaims, then remove AllowUnscopedTokenClaims")
	}
}
