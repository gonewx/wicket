// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
)

// Dynamic client registration (RFC 7591) is served by a separate package
// that imports this one; this package never imports it. The package enables
// the feature through EnableClientRegistration, the only switch of the
// feature: the client registration route is registered with the root
// container and yields no handler until the switch is set, and discovery
// advertises the endpoint only once it is. Enabling the feature makes the
// client registration store seam required.

// clientRegistrationFeatureName names dynamic client registration among the
// features that depend on the client registration store.
const clientRegistrationFeatureName = "dynamic client registration"

// ClientRegistrationServices is what the client registration endpoint
// handler is built from. Every request builds the handler again from the
// services of its scope.
type ClientRegistrationServices struct {
	// Store is the host's client registration store, the same value every
	// client read is served from.
	Store storage.ClientRegistrationStore
	// Validator is the client configuration validator the runtime applies
	// to every loaded client.
	Validator validators.ClientConfigurationValidator
	// HighSecurityProfileEnabled reports whether the high security profile
	// is enabled.
	HighSecurityProfileEnabled bool
	// Clock tells the registration time.
	Clock services.SystemClock
	// BaseUrl is the base URL of the request, the one discovery advertises
	// the endpoints under, without a trailing slash.
	BaseUrl string
	// Logger is the container logger.
	Logger *slog.Logger
	// GrantRevoker removes the grants a client left in the stores once its
	// registration has been deleted. Without it the client configuration
	// endpoint does not delete registrations.
	GrantRevoker ClientGrantRevoker
	// Validation is the host's validation options. Registration and update
	// refuse a redirect_uris value, client_uri, logo_uri or
	// backchannel_logout_uri that starts with one of its
	// InvalidRedirectUriPrefixes. Nil, or options whose list holds no
	// non-empty prefix (empty, or empty strings only), stand for the default
	// list of config_options.NewValidationOptions: such a list does not turn
	// the scheme check off.
	Validation *config_options.ValidationOptions
}

// ClientGrantRevoker removes the grants of a client from the stores:
// authorization codes, refresh tokens, reference tokens, user consents and
// persisted grants. The client configuration endpoint calls it after it
// deleted the client's registration; a host retries a failed cascade by
// calling it again. *services_impl.ClientGrantRevoker implements it.
type ClientGrantRevoker interface {
	// Revoke removes the grants of clientId and reports the stores that
	// failed. Calling it again is safe.
	Revoke(ctx context.Context, clientId string) error
}

// ClientRegistrationHandlerFactory builds the client registration endpoint
// handler from the services of a request scope.
type ClientRegistrationHandlerFactory func(ClientRegistrationServices) (hosting.EndpointHandler, error)

// EnableClientRegistration enables dynamic client registration with the
// factory of its endpoint handler. It is meant to be called by the client
// registration package, not by hosts directly. The client registration
// store seam becomes required: Freeze fails unless SetClientRegistrationStore
// was called, and AllowInMemoryFallback does not exempt it. It panics after
// Freeze, for a nil factory and when called a second time.
func (c *ServerConfig) EnableClientRegistration(factory ClientRegistrationHandlerFactory) {
	if c.frozen {
		panic("EnableClientRegistration must not be called after Freeze")
	}
	if factory == nil {
		panic("EnableClientRegistration requires a handler factory")
	}
	if c.clientRegistrationHandlerFactory != nil {
		panic("EnableClientRegistration must not be called twice")
	}
	c.clientRegistrationHandlerFactory = factory
	c.enableClientRegistrationDependentFeature(clientRegistrationFeatureName)
}

// ClientRegistrationEnabled reports whether dynamic client registration was
// enabled with EnableClientRegistration. The client registration route and
// the discovery advertisement both read it.
func (c *ServerConfig) ClientRegistrationEnabled() bool {
	return c != nil && c.clientRegistrationHandlerFactory != nil
}

// RefuseClientRegistrationPrivateNetworkUris declares that dynamic client
// registration refuses private network URIs. It is meant to be called by the
// client registration package, not by hosts directly; a host turns
// clientregistration.Options.RefusePrivateNetworkUris on instead. While
// ClientRegistrationOutboundFilteringEnabled reports true, the server's own
// outbound clients refuse non-public addresses. It panics after Freeze. A
// repeated call has no further effect.
func (c *ServerConfig) RefuseClientRegistrationPrivateNetworkUris() {
	if c.frozen {
		panic("RefuseClientRegistrationPrivateNetworkUris must not be called after Freeze")
	}
	c.clientRegistrationRefusesPrivateNetworkUris = true
}

// ClientRegistrationOutboundFilteringEnabled reports whether the outbound
// clients wicket builds itself refuse non-public addresses: dynamic client
// registration is enabled and either refuses private network URIs or the
// high security profile is enabled. The default back-channel logout client
// and the dedicated JWK Set transport of private_key_jwt read it; a client or
// transport the host injected is used as it is.
func (c *ServerConfig) ClientRegistrationOutboundFilteringEnabled() bool {
	return c.ClientRegistrationEnabled() && (c.clientRegistrationRefusesPrivateNetworkUris || c.HighSecurityProfileEnabled())
}

// errClientRegistrationUnavailable is what the client registration route
// reports when the enabled feature cannot be served; the detail is logged.
var errClientRegistrationUnavailable = errors.New("client registration is enabled but cannot be served")

// clientRegistrationHandler builds the endpoint handler of the enabled
// feature from deps, which carry everything but the store. It fails
// when the store cannot be read or the factory fails, after logging the
// cause with deps.Logger.
func (c *ServerConfig) clientRegistrationHandler(deps ClientRegistrationServices) (hosting.EndpointHandler, error) {
	handler, err := c.buildClientRegistrationHandler(deps)
	if err != nil {
		if deps.Logger != nil {
			deps.Logger.Error("client registration is enabled but cannot be served", slog.String("error", err.Error()))
		}
		return nil, errClientRegistrationUnavailable
	}
	return handler, nil
}

func (c *ServerConfig) buildClientRegistrationHandler(deps ClientRegistrationServices) (hosting.EndpointHandler, error) {
	if !c.ClientRegistrationEnabled() {
		return nil, errors.New("client registration is not enabled")
	}
	store, err := c.clientRegistrationStoreForFeature()
	if err != nil {
		return nil, err
	}
	deps.Store = store
	handler, err := c.clientRegistrationHandlerFactory(deps)
	if err != nil {
		return nil, fmt.Errorf("build client registration handler: %w", err)
	}
	if handler == nil {
		return nil, errors.New("client registration handler factory returned no handler")
	}
	return handler, nil
}
