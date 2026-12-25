// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
)

// loopbackOrigins are the literal loopback addresses of RFC 8252 section 7.3.
// localhost is not one of them (section 8.3).
var loopbackOrigins = []string{"http://127.0.0.1", "http://[::1]"}

// LoopbackRedirectUriValidator decorates a redirect URI validator so that a
// native app can listen on any port of a loopback address it has registered
// (RFC 8252 section 7.3).
//
// Any program of the machine can own the port, so this is for clients only
// whose response is of no use to another program: PKCE is required, the plain
// method is not allowed, and neither the implicit nor the hybrid grant can
// return tokens from the authorization endpoint. Everything but the port is
// compared character by character. All other addresses and clients, and the
// addresses after a logout, are left to the wrapped validator.
type LoopbackRedirectUriValidator struct {
	inner validators.RedirectUriValidator
}

// NewLoopbackRedirectUriValidator wraps inner.
func NewLoopbackRedirectUriValidator(inner validators.RedirectUriValidator) *LoopbackRedirectUriValidator {
	return &LoopbackRedirectUriValidator{inner: inner}
}

func (v *LoopbackRedirectUriValidator) IsRedirectUriValid(requestedUri string, client *storage_models.Client) bool {
	if v.inner.IsRedirectUriValid(requestedUri, client) {
		return true
	}
	if !anyLoopbackPortAllowed(client) {
		return false
	}
	requested, ok := withoutLoopbackPort(requestedUri)
	return ok && slices.ContainsFunc(client.RedirectUris, func(uri string) bool {
		registered, ok := withoutLoopbackPort(uri)
		return ok && registered == requested
	})
}

func (v *LoopbackRedirectUriValidator) IsPostLogoutRedirectUriValid(requestedUri string, client *storage_models.Client) bool {
	return v.inner.IsPostLogoutRedirectUriValid(requestedUri, client)
}

// anyLoopbackPortAllowed reports whether an authorization response is of no
// use to a program that intercepts it, whatever the client requests.
func anyLoopbackPortAllowed(client *storage_models.Client) bool {
	grants := client.AllowedGrantTypes()
	return client.RequirePkce && !client.AllowPlainTextPkce &&
		!slices.Contains(grants, wicket.GrantTypeImplicit) && !slices.Contains(grants, wicket.GrantTypeHybrid)
}

// withoutLoopbackPort returns uri without its port. ok is false when uri is
// not on a loopback address or has a port other than 1 to 65535.
func withoutLoopbackPort(uri string) (result string, ok bool) {
	for _, origin := range loopbackOrigins {
		rest, found := strings.CutPrefix(uri, origin)
		if !found {
			continue
		}
		if port, given := strings.CutPrefix(rest, ":"); given {
			end := strings.IndexAny(port, "/?")
			if end < 0 {
				end = len(port)
			}
			// ParseUint takes decimal digits only, without a sign.
			if number, err := strconv.ParseUint(port[:end], 10, 16); err != nil || number == 0 {
				return "", false
			}
			rest = port[end:]
		}
		// Anything else would go on with the host.
		if rest == "" || rest[0] == '/' || rest[0] == '?' {
			return origin + rest, true
		}
		return "", false
	}
	return "", false
}
