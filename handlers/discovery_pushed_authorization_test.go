// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
)

func TestSettlePushedAuthorizationAdvertisement(t *testing.T) {
	t.Parallel()

	const base = "https://op.example"
	routes := []string{"/" + wicket.ProtocolRoutePathsPushedAuthorization, "/" + wicket.ProtocolRoutePathsMtlsPushedAuthorization}
	tests := map[string]struct {
		declared   discoveryPushedAuthorization
		routes     []string
		domain     string
		aliases    bool
		wantURL    string
		wantFlag   any
		wantAlias  string
		hostValues bool
		// options shapes: authorize switched off, nil Endpoints, nil options
		authorizeOff bool
		nilEndpoints bool
		nilOptions   bool
	}{
		"not served":               {routes: routes, aliases: true},
		"not served, host keys":    {routes: routes, hostValues: true},
		"served, unrouted":         {declared: discoveryPushedAuthorization{served: true}, routes: nil},
		"served":                   {declared: discoveryPushedAuthorization{served: true}, routes: routes, wantURL: base + "/connect/pushedauthorization", wantFlag: false},
		"served and required":      {declared: discoveryPushedAuthorization{served: true, required: true}, routes: routes, wantURL: base + "/connect/pushedauthorization", wantFlag: true},
		"path alias":               {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, wantURL: base + "/connect/pushedauthorization", wantFlag: false, wantAlias: base + "/connect/mtls/pushedauthorization"},
		"domain alias":             {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, domain: "mtls.op.example", wantURL: base + "/connect/pushedauthorization", wantFlag: false, wantAlias: "https://mtls.op.example/connect/pushedauthorization"},
		"sub-domain alias":         {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, domain: "mtls", wantURL: base + "/connect/pushedauthorization", wantFlag: false, wantAlias: "https://mtls.op.example/connect/pushedauthorization"},
		"alias route missing":      {declared: discoveryPushedAuthorization{served: true}, routes: routes[:1], aliases: true, wantURL: base + "/connect/pushedauthorization", wantFlag: false},
		"no aliases entry":         {declared: discoveryPushedAuthorization{served: true}, routes: routes, wantURL: base + "/connect/pushedauthorization", wantFlag: false},
		"authorize off":            {declared: discoveryPushedAuthorization{served: true, required: true}, routes: routes, aliases: true, authorizeOff: true},
		"authorize off, host keys": {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, hostValues: true, authorizeOff: true},
		"nil endpoints":            {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, nilEndpoints: true, wantURL: base + "/connect/pushedauthorization", wantFlag: false, wantAlias: base + "/connect/mtls/pushedauthorization"},
		"nil options":              {declared: discoveryPushedAuthorization{served: true}, routes: routes, aliases: true, nilOptions: true, wantURL: base + "/connect/pushedauthorization", wantFlag: false, wantAlias: base + "/connect/mtls/pushedauthorization"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := config_options.NewWicketOptions()
			options.MutualTls.DomainName = tc.domain
			options.Endpoints.EnableAuthorizeEndpoint = !tc.authorizeOff
			if tc.nilEndpoints {
				options.Endpoints = nil
			}
			if tc.nilOptions {
				options = nil
			}
			document := map[string]any{}
			if tc.aliases {
				document[wicket.DiscoveryMtlsEndpointAliases] = map[string]string{wicket.DiscoveryTokenEndpoint: base + "/connect/mtls/token"}
			}
			if tc.hostValues {
				document[wicket.DiscoveryPushedAuthorizationRequestEndpoint] = base + "/connect/pushedauthorization"
				document[wicket.DiscoveryRequirePushedAuthorizationRequests] = true
				if aliases, ok := document[wicket.DiscoveryMtlsEndpointAliases].(map[string]string); ok {
					aliases[wicket.DiscoveryPushedAuthorizationRequestEndpoint] = base + "/connect/mtls/pushedauthorization"
				}
			}
			settlePushedAuthorizationAdvertisement(document, base+"/", options, discoveryAssembly{endpointPaths: tc.routes}, tc.declared)

			url, ok := document[wicket.DiscoveryPushedAuthorizationRequestEndpoint]
			if tc.wantURL == "" {
				if ok {
					t.Fatalf("endpoint advertised: %v", url)
				}
				if _, ok := document[wicket.DiscoveryRequirePushedAuthorizationRequests]; ok {
					t.Fatal("requirement advertised")
				}
			} else {
				if url != tc.wantURL {
					t.Fatalf("endpoint = %v, want %s", url, tc.wantURL)
				}
				if flag := document[wicket.DiscoveryRequirePushedAuthorizationRequests]; flag != tc.wantFlag {
					t.Fatalf("requirement = %v, want %v", flag, tc.wantFlag)
				}
			}
			aliases, _ := document[wicket.DiscoveryMtlsEndpointAliases].(map[string]string)
			alias, ok := aliases[wicket.DiscoveryPushedAuthorizationRequestEndpoint]
			if tc.wantAlias == "" {
				if ok {
					t.Fatalf("alias advertised: %s", alias)
				}
				return
			}
			if alias != tc.wantAlias {
				t.Fatalf("alias = %q, want %q", alias, tc.wantAlias)
			}
		})
	}
}

// TestPushedAuthorizationSubDomainAliasSplitsBaseUrl mirrors
// TestMtlsSubDomainAliasSplitsBaseUrl in responses/impl: for the same baseUrl
// the pushed authorization alias has the shape of the token alias, only the
// route differs.
func TestPushedAuthorizationSubDomainAliasSplitsBaseUrl(t *testing.T) {
	t.Parallel()

	routes := []string{"/" + wicket.ProtocolRoutePathsPushedAuthorization, "/" + wicket.ProtocolRoutePathsMtlsPushedAuthorization}
	tests := []struct {
		name    string
		baseUrl string
		want    string
	}{
		{name: "with port", baseUrl: "https://wicket.test:8443", want: "https://mtls.wicket.test:8443/connect/pushedauthorization"},
		{name: "with path prefix", baseUrl: "https://wicket.test/tenant/a", want: "https://mtls.wicket.test/tenant/a/connect/pushedauthorization"},
		{name: "path prefix with trailing slash", baseUrl: "https://wicket.test/tenant/", want: "https://mtls.wicket.test/tenant/connect/pushedauthorization"},
		{name: "userinfo and query dropped", baseUrl: "https://u@wicket.test/p?q=1", want: "https://mtls.wicket.test/p/connect/pushedauthorization"},
		{name: "no scheme falls back to path form", baseUrl: "wicket.test", want: "wicket.test/connect/mtls/pushedauthorization"},
		{name: "no scheme with port falls back to path form", baseUrl: "wicket.test:8443", want: "wicket.test:8443/connect/mtls/pushedauthorization"},
		{name: "unparsable falls back to path form", baseUrl: "https://[::1", want: "https://[::1/connect/mtls/pushedauthorization"},
		{name: "no host name with port falls back to path form", baseUrl: "https://:8443", want: "https://:8443/connect/mtls/pushedauthorization"},
		{name: "no host name with path prefix falls back to path form", baseUrl: "https://:8443/tenant", want: "https://:8443/tenant/connect/mtls/pushedauthorization"},
		{name: "IPv4 host falls back to path form", baseUrl: "https://127.0.0.1", want: "https://127.0.0.1/connect/mtls/pushedauthorization"},
		{name: "IPv4 host with port falls back to path form", baseUrl: "https://127.0.0.1:8443", want: "https://127.0.0.1:8443/connect/mtls/pushedauthorization"},
		{name: "IPv6 host falls back to path form", baseUrl: "https://[::1]", want: "https://[::1]/connect/mtls/pushedauthorization"},
		{name: "IPv6 host with port falls back to path form", baseUrl: "https://[::1]:8443", want: "https://[::1]:8443/connect/mtls/pushedauthorization"},
		{name: "IP host with path prefix falls back to path form", baseUrl: "https://127.0.0.1/tenant", want: "https://127.0.0.1/tenant/connect/mtls/pushedauthorization"},
		{name: "IP host with userinfo and query falls back to path form", baseUrl: "https://u@127.0.0.1/p?q=1", want: "https://u@127.0.0.1/p?q=1/connect/mtls/pushedauthorization"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			options := config_options.NewWicketOptions()
			options.MutualTls.DomainName = "mtls"
			document := map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]string{},
			}
			settlePushedAuthorizationAdvertisement(document, tc.baseUrl, options, discoveryAssembly{endpointPaths: routes}, discoveryPushedAuthorization{served: true})

			aliases, _ := document[wicket.DiscoveryMtlsEndpointAliases].(map[string]string)
			if got := aliases[wicket.DiscoveryPushedAuthorizationRequestEndpoint]; got != tc.want {
				t.Fatalf("baseUrl %q: got alias %q, want %q", tc.baseUrl, got, tc.want)
			}
		})
	}
}
