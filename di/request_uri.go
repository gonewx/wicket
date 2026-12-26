// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"net/http"
	"slices"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/accessor"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// SetJwtRequestUriHttpClient injects the client that fetches request objects
// passed by reference (request_uri) while Endpoints.EnableJwtRequestUri is on.
// It is needed for addresses inside the host's network, for a proxy and for a
// certificate authority of the host.
//
// The transport is used as it is, so addresses are no longer restricted, also
// with http.DefaultClient: call SetJwtRequestUriPolicy too and allow only the
// addresses you expect. Freeze logs a warning when the policy is missing. Only
// https addresses are fetched, redirects are not followed, and the limits of
// time, size and number of fetches stay in force; a shorter timeout of the
// client applies as well.
//
// client is copied here, not deeply, so changes to its fields afterwards have no
// effect; it and its transport are neither modified nor closed. The transport has to give up when the
// context of its request ends, and needs a dial timeout of its own:
// http.Transport goes on dialing after that.
//
// With nil, the default, a client of wicket is used that connects to public
// addresses only and uses no proxy. So does the services.JwtRequestUriHttpClient
// a host takes from the container itself: it never uses the client or the
// policy set here.
func (c *ServerConfig) SetJwtRequestUriHttpClient(client *http.Client) {
	c.mustBeMutable("SetJwtRequestUriHttpClient")
	if client != nil {
		// The constructor of the fetcher replaces http.DefaultClient, which it
		// knows by its address. A host that names it here means it.
		copied := *client
		client = &copied
	}
	c.jwtRequestUriHttpClient = client
}

// SetJwtRequestUriPolicy sets the function that decides whether a request
// object may be fetched from a request_uri, for instance only from those
// registered for the client. Compare whole values, not prefixes or hosts: uri
// is the value the client sent, with its fragment. When policy returns false
// the address is neither resolved nor connected to, and the attempt does not
// count as a fetch under way.
//
// policy is called before every fetch, before the user or the client is
// authenticated, and concurrently. It should only look into memory or a cache,
// has to return when ctx ends, and must not panic: the panic is not recovered,
// and the HTTP connection is dropped.
//
// With nil, the default, every address the client can reach may be fetched.
func (c *ServerConfig) SetJwtRequestUriPolicy(policy func(ctx context.Context, client *storage_models.Client, uri string) bool) {
	c.mustBeMutable("SetJwtRequestUriPolicy")
	c.jwtRequestUriPolicy = policy
}

// warnJwtRequestUriClient warns of a client of the host that fetches from
// whatever address it is given.
func (c *ServerConfig) warnJwtRequestUriClient(logger *slog.Logger) {
	if c.jwtRequestUriHttpClient == nil || c.jwtRequestUriPolicy != nil || !c.fetchesRequestObjects() {
		return
	}
	logger.Warn("request objects are fetched with a client of the host and no policy is set: anybody who knows a client_id can make the server send requests to every https address this client reaches; call SetJwtRequestUriPolicy")
}

// fetchesRequestObjects reports whether a bound WicketOptions value has
// request objects passed by reference switched on.
func (c *ServerConfig) fetchesRequestObjects() bool {
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	return slices.ContainsFunc(c.highSecurityProfileOptions, func(options *config_options.WicketOptions) bool {
		return options != nil && options.Endpoints != nil && options.Endpoints.EnableJwtRequestUri
	})
}

// jwtRequestUriHttpClientFromProvider yields the fetcher of the authorization
// endpoint, with the settings of the host. The one registered in the container
// has none of them.
func jwtRequestUriHttpClientFromProvider(p godi.Provider) services.JwtRequestUriHttpClient {
	cfg := godi.GetRequired[*ServerConfig](p)
	fetcher := services_impl.NewJwtRequestUriHttpClient(cfg.jwtRequestUriHttpClient, godi.GetRequired[*config_options.WicketOptions](p))
	fetcher.SetPolicy(cfg.jwtRequestUriPolicy)
	fetcher.SetLogger(godi.GetRequired[*slog.Logger](p))
	if current, ok := godi.Get[accessor.HttpContextAccessor](p); ok {
		fetcher.SetRequestContext(func() context.Context {
			if request := current.Request(); request != nil {
				return request.Context()
			}
			return nil
		})
	}
	return fetcher
}
