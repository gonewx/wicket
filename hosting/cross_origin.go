// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/utils"
)

const (
	headerOrigin                     = "Origin"
	headerAccessControlAllowOrigin   = "Access-Control-Allow-Origin"
	headerAccessControlRequestMethod = "Access-Control-Request-Method"
	crossOriginAllowedHeaders        = "Authorization, Content-Type, DPoP"
	crossOriginExposedHeaders        = "DPoP-Nonce, WWW-Authenticate"
	maxOriginLength                  = 512
)

// crossOriginEndpoint is an endpoint that may be read across origins: its
// methods, and whether the options leave it switched on.
type crossOriginEndpoint struct {
	methods string
	served  func(*config_options.WicketOptions) bool
}

func discoveryServed(o *config_options.WicketOptions) bool {
	return o.Endpoints.EnableDiscoveryEndpoint
}

// alwaysServed is for the endpoints that have a route only while they are
// enabled.
func alwaysServed(*config_options.WicketOptions) bool { return true }

// crossOriginEndpoints holds the endpoints that may be read across origins. The
// authorization endpoint must never be among them (RFC 9700 section 2.6), nor
// may the other endpoints a browser navigates to or that act on its session.
// The mutual TLS routes are left out because a browser cannot present the
// certificate without credentials.
var crossOriginEndpoints = map[string]crossOriginEndpoint{
	routeKey(wicket.ProtocolRoutePathsAuthorizationServerMetadata): {http.MethodGet, discoveryServed},
	routeKey(wicket.ProtocolRoutePathsDiscoveryConfiguration):      {http.MethodGet, discoveryServed},
	routeKey(wicket.ProtocolRoutePathsDiscoveryWebKeys): {http.MethodGet, func(o *config_options.WicketOptions) bool {
		return discoveryServed(o) && o.Discovery.ShowKeySet
	}},
	routeKey(wicket.ProtocolRoutePathsToken): {http.MethodPost, func(o *config_options.WicketOptions) bool {
		return o.Endpoints.EnableTokenEndpoint
	}},
	routeKey(wicket.ProtocolRoutePathsUserInfo): {"GET, POST", func(o *config_options.WicketOptions) bool {
		return o.Endpoints.EnableUserInfoEndpoint
	}},
	routeKey(wicket.ProtocolRoutePathsRevocation): {http.MethodPost, func(o *config_options.WicketOptions) bool {
		return o.Endpoints.EnableTokenRevocationEndpoint
	}},
	routeKey(wicket.ProtocolRoutePathsPushedAuthorization): {http.MethodPost, alwaysServed},
	routeKey(wicket.ProtocolRoutePathsDeviceAuthorization): {http.MethodPost, func(o *config_options.WicketOptions) bool {
		return o.Endpoints.EnableDeviceAuthorizationEndpoint
	}},
	routeKey(wicket.ProtocolRoutePathsClientRegistration): {"GET, POST, PUT, DELETE", alwaysServed},
}

func routeKey(path string) string { return strings.ToLower(utils.EnsureLeadingSlash(path)) }

// OriginDecision reports whether origin may read the responses of the server.
// scope is the scope of the request.
type OriginDecision func(ctx context.Context, scope godi.Provider, origin string) bool

// CrossOriginAccess answers cross-origin requests of browsers to the endpoints
// it was built for (Fetch Standard, CORS protocol). An allowed origin is
// returned by name, never as a wildcard, and credentials are never allowed.
type CrossOriginAccess struct {
	options   *config_options.WicketOptions
	endpoints map[string]crossOriginEndpoint
	maxAge    string
	decision  OriginDecision
}

// NewCrossOriginAccess builds the access for the paths of options.Cors, which it
// reads once. It fails for a path that must not or cannot be read across
// origins, for an empty list and for a negative preflight cache duration. The
// authorization server metadata is opened together with the discovery document.
// An endpoint that options switch off answers as it does without CORS.
func NewCrossOriginAccess(options *config_options.WicketOptions, decision OriginDecision) (*CrossOriginAccess, error) {
	if options == nil {
		return nil, errors.New("cross-origin access needs options")
	}
	cors := options.Cors
	if cors == nil {
		cors = config_options.NewCorsOptions()
	}
	if decision == nil {
		return nil, errors.New("cross-origin access needs a decision about origins")
	}
	if len(cors.CorsPaths) == 0 {
		return nil, errors.New("WicketOptions.Cors.CorsPaths is empty")
	}
	access := &CrossOriginAccess{options: options, endpoints: map[string]crossOriginEndpoint{}, decision: decision}
	for _, path := range cors.CorsPaths {
		key := routeKey(path)
		endpoint, ok := crossOriginEndpoints[key]
		if !ok {
			return nil, fmt.Errorf("WicketOptions.Cors.CorsPaths: %q cannot be opened to other origins", path)
		}
		access.endpoints[key] = endpoint
	}
	if endpoint, ok := access.endpoints[routeKey(wicket.ProtocolRoutePathsDiscoveryConfiguration)]; ok {
		access.endpoints[routeKey(wicket.ProtocolRoutePathsAuthorizationServerMetadata)] = endpoint
	}
	if duration := cors.PreflightCacheDuration; duration != nil {
		if *duration < 0 {
			return nil, fmt.Errorf("WicketOptions.Cors.PreflightCacheDuration is negative: %s", *duration)
		}
		access.maxAge = strconv.FormatInt(int64(*duration/time.Second), 10)
	}
	return access, nil
}

// answer adds the headers of the CORS protocol to the response to r and
// reports whether r was a preflight request, which it then has answered. It is
// called for a request one of the endpoints of the server handles.
func (a *CrossOriginAccess) answer(w http.ResponseWriter, r *http.Request, scope godi.Provider) bool {
	if a == nil {
		return false
	}
	endpoint, ok := a.endpointOf(r.URL.Path)
	if !ok || !endpoint.served(a.options) {
		return false
	}
	preflight := r.Method == http.MethodOptions && r.Header.Get(headerOrigin) != "" && r.Header.Get(headerAccessControlRequestMethod) != ""
	header := w.Header()
	// A layer of the host in front has decided already.
	if _, decided := header[headerAccessControlAllowOrigin]; !decided {
		utils.AddVary(header, headerOrigin)
		if origin, ok := requestOrigin(r); ok && a.decision(r.Context(), scope, origin) {
			header.Set(headerAccessControlAllowOrigin, origin)
			if preflight {
				header.Set("Access-Control-Allow-Methods", endpoint.methods)
				header.Set("Access-Control-Allow-Headers", crossOriginAllowedHeaders)
				if a.maxAge != "" {
					header.Set("Access-Control-Max-Age", a.maxAge)
				}
			} else {
				header.Set("Access-Control-Expose-Headers", crossOriginExposedHeaders)
			}
		}
	}
	if preflight {
		w.WriteHeader(http.StatusNoContent)
	}
	return preflight
}

func (a *CrossOriginAccess) endpointOf(path string) (crossOriginEndpoint, bool) {
	path = strings.ToLower(path)
	metadata := routeKey(wicket.ProtocolRoutePathsAuthorizationServerMetadata)
	if strings.HasPrefix(path, metadata+"/") {
		path = metadata
	}
	endpoint, ok := a.endpoints[path]
	return endpoint, ok
}

// requestOrigin returns the origin of r. An opaque origin ("null"), more than
// one value and anything that is not a scheme, a host and an optional port
// yield none.
func requestOrigin(r *http.Request) (string, bool) {
	values := r.Header.Values(headerOrigin)
	if len(values) != 1 || len(values[0]) > maxOriginLength {
		return "", false
	}
	origin := values[0]
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" || strings.Contains(origin, "*") || origin != parsed.Scheme+"://"+parsed.Host {
		return "", false
	}
	return origin, true
}
