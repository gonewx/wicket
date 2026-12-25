// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"log/slog"

	"github.com/gonewx/wicket/internal/redirecturi"
)

// redirectUriAccepted reports whether redirectUri has a form the server
// redirects to, before it is compared with the registered ones: an absolute
// URI without a fragment that starts with none of the refused prefixes.
func (v *AuthorizeRequestValidator) redirectUriAccepted(redirectUri string) bool {
	if !redirecturi.IsAbsolute(redirectUri) {
		return false
	}
	if redirecturi.HasRefusedPrefix(redirectUri, redirecturi.RefusedPrefixes(v.options.Validation)) {
		v.logger.Debug("redirect_uri starts with a prefix refused by WicketOptions.Validation.InvalidRedirectUriPrefixes, or with vbscript:",
			slog.String("redirect_uri", redirectUri))
		return false
	}
	return true
}
