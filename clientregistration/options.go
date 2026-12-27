// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package clientregistration serves dynamic client registration (RFC 7591):
// a client posts its metadata to the client registration endpoint and
// receives a client identifier, a client secret when it authenticates with
// one, and a registration access token.
//
// The package is separate from the core: a host that does not import it
// keeps its dependencies and behavior. A host enables registration with
// Enable before Freeze and injects the client registration store with
// di.ServerConfig.SetClientRegistrationStore; Freeze fails without it.
package clientregistration

import (
	"fmt"
	"slices"

	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
)

// Options configures dynamic client registration.
type Options struct {
	// Admission decides which registration requests are admitted. It is
	// required; OpenRegistration and RequireInitialAccessToken build the
	// two policies this package offers.
	Admission Admission
	// AllowedScopes lists every scope a client may register. A registration
	// whose scope names another value is refused.
	AllowedScopes []string
	// DefaultScopes are the scopes of a client that registers no scope.
	// Each must be one of AllowedScopes.
	DefaultScopes []string
	// PublicClientCors lets a client that registers the token endpoint
	// authentication method none pass the cross-origin checks for the
	// origins of its http and https redirection URIs. It is off by default:
	// such a client then has no allowed cross-origin origin. Under open
	// registration, turning it on lets anyone who registers a client make
	// any origin pass the cross-origin checks. The checks take place once
	// di.ServerConfig.EnableCors is called.
	PublicClientCors bool
	// RefusePrivateNetworkUris refuses, with invalid_client_metadata, a
	// registration or update whose jwks_uri, backchannel_logout_uri,
	// client_uri or logo_uri is not an https URI or names a literal
	// loopback, private, link-local or other non-public address (see
	// package netguard). The same switch makes the outbound clients wicket
	// builds itself, the dedicated JWK Set transport of private_key_jwt and
	// the default back-channel logout client, refuse a connection to such an
	// address after name resolution and use no proxy. A client or
	// transport the host injected, with
	// di.ServerConfig.SetBackChannelLogoutHttpClient or
	// clientassertion.Options.HTTPClient, keeps its transport as it is
	// (back-channel logout delivery still forces the injected client not to
	// follow redirects). While the high
	// security profile is enabled, all of this is in force whatever the
	// switch says. An http jwks_uri is then refused at registration even
	// when clientassertion.Options.AllowInsecureJwksUri is true.
	//
	// The scheme prefix check does not depend on this switch: whether it
	// is on or off, a redirect_uris value, client_uri, logo_uri or
	// backchannel_logout_uri that starts with one of the host's
	// WicketOptions.Validation.InvalidRedirectUriPrefixes (the default list
	// when that list is empty), such as javascript: or data:, is refused.
	RefusePrivateNetworkUris bool
	// MaxRedirectUris is how many redirect_uris a client may register. More
	// are refused with invalid_redirect_uri. Zero stands for
	// DefaultMaxRedirectUris; Enable panics for a negative number.
	MaxRedirectUris int
}

// DefaultMaxRedirectUris is how many redirect_uris a client may register while
// Options.MaxRedirectUris is zero.
const DefaultMaxRedirectUris = 100

// Enable enables dynamic client registration on cfg with options: the
// client registration endpoint is served and discovery advertises it. The
// client registration store seam becomes required, whether or not
// AllowInMemoryFallback is declared. It panics without an admission policy,
// for a default scope that is not allowed, for a negative MaxRedirectUris, after
// Freeze and when called a second time.
func Enable(cfg *di.ServerConfig, options Options) {
	if cfg == nil {
		panic("clientregistration.Enable requires a server configuration")
	}
	if options.Admission == nil {
		panic("clientregistration.Enable requires an admission policy: use OpenRegistration or RequireInitialAccessToken")
	}
	for _, scope := range options.DefaultScopes {
		if !slices.Contains(options.AllowedScopes, scope) {
			panic(fmt.Sprintf("clientregistration.Enable: default scope %q is not an allowed scope", scope))
		}
	}
	if options.MaxRedirectUris < 0 {
		panic("clientregistration.Enable: MaxRedirectUris is negative")
	}
	declared := Options{
		Admission:                options.Admission,
		AllowedScopes:            slices.Clone(options.AllowedScopes),
		DefaultScopes:            slices.Clone(options.DefaultScopes),
		PublicClientCors:         options.PublicClientCors,
		RefusePrivateNetworkUris: options.RefusePrivateNetworkUris,
		MaxRedirectUris:          options.MaxRedirectUris,
	}
	cfg.EnableClientRegistration(func(services di.ClientRegistrationServices) (hosting.EndpointHandler, error) {
		return newHandler(services, declared), nil
	})
	if declared.RefusePrivateNetworkUris {
		cfg.RefuseClientRegistrationPrivateNetworkUris()
	}
}
