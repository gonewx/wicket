// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
)

func TestMtlsEndpointAliasesAreWellFormedUrls(t *testing.T) {
	cases := []struct {
		name       string
		domainName string
		wantHost   string
		wantPath   string
	}{
		{name: "path form", domainName: "", wantHost: "wicket.test", wantPath: "/connect/mtls/token"},
		{name: "sub-domain form", domainName: "mtls", wantHost: "mtls.wicket.test", wantPath: "/connect/token"},
		{name: "domain form", domainName: "mtls.example.test", wantHost: "mtls.example.test", wantPath: "/connect/token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			generator := &DiscoveryResponseGenerator{options: &config_options.WicketOptions{
				MutualTls: &config_options.MutualTlsOptions{Enabled: true, DomainName: tc.domainName},
			}}
			raw := generator.constructMtlsEndpoint("https://wicket.test", "https://wicket.test", wicket.ProtocolRoutePathsToken)
			parsed, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("alias %q does not parse: %v", raw, err)
			}
			if parsed.Scheme != "https" || parsed.Host != tc.wantHost || parsed.Path != tc.wantPath {
				t.Fatalf("alias %q: got scheme %q host %q path %q, want https %q %q", raw, parsed.Scheme, parsed.Host, parsed.Path, tc.wantHost, tc.wantPath)
			}
		})
	}
}

func TestMtlsSubDomainAliasSplitsBaseUrl(t *testing.T) {
	cases := []struct {
		name    string
		baseUrl string
		want    string
	}{
		{name: "with port", baseUrl: "https://wicket.test:8443", want: "https://mtls.wicket.test:8443/connect/token"},
		{name: "with path prefix", baseUrl: "https://wicket.test/tenant/a", want: "https://mtls.wicket.test/tenant/a/connect/token"},
		{name: "path prefix with trailing slash", baseUrl: "https://wicket.test/tenant/", want: "https://mtls.wicket.test/tenant/connect/token"},
		{name: "userinfo and query dropped", baseUrl: "https://u@wicket.test/p?q=1", want: "https://mtls.wicket.test/p/connect/token"},
		{name: "no scheme falls back to path form", baseUrl: "wicket.test", want: "wicket.test/connect/mtls/token"},
		{name: "no scheme with port falls back to path form", baseUrl: "wicket.test:8443", want: "wicket.test:8443/connect/mtls/token"},
		{name: "unparsable falls back to path form", baseUrl: "https://[::1", want: "https://[::1/connect/mtls/token"},
		{name: "no host name with port falls back to path form", baseUrl: "https://:8443", want: "https://:8443/connect/mtls/token"},
		{name: "no host name with path prefix falls back to path form", baseUrl: "https://:8443/tenant", want: "https://:8443/tenant/connect/mtls/token"},
		// An IP literal host has no sub-domain: these fall back to the path form.
		// The pushed authorization alias mirrors this table, see
		// TestPushedAuthorizationSubDomainAliasSplitsBaseUrl in handlers.
		{name: "IPv4 host falls back to path form", baseUrl: "https://127.0.0.1", want: "https://127.0.0.1/connect/mtls/token"},
		{name: "IPv4 host with port falls back to path form", baseUrl: "https://127.0.0.1:8443", want: "https://127.0.0.1:8443/connect/mtls/token"},
		{name: "IPv6 host falls back to path form", baseUrl: "https://[::1]", want: "https://[::1]/connect/mtls/token"},
		{name: "IPv6 host with port falls back to path form", baseUrl: "https://[::1]:8443", want: "https://[::1]:8443/connect/mtls/token"},
		{name: "IP host with path prefix falls back to path form", baseUrl: "https://127.0.0.1/tenant", want: "https://127.0.0.1/tenant/connect/mtls/token"},
		{name: "IP host with userinfo and query falls back to path form", baseUrl: "https://u@127.0.0.1/p?q=1", want: "https://u@127.0.0.1/p?q=1/connect/mtls/token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			generator := &DiscoveryResponseGenerator{options: &config_options.WicketOptions{
				MutualTls: &config_options.MutualTlsOptions{Enabled: true, DomainName: "mtls"},
			}}
			got := generator.constructMtlsEndpoint(tc.baseUrl, tc.baseUrl, wicket.ProtocolRoutePathsToken)
			if got != tc.want {
				t.Fatalf("baseUrl %q: got alias %q, want %q", tc.baseUrl, got, tc.want)
			}
		})
	}
}
