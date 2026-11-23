// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/accessor"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
)

// resolveTrustedProxyOrigins resolves ServerUrls and IssuerNameService from a
// request scope serving a plain HTTP request from 10.0.0.5 that carries
// forwarding headers, and returns the origin each of them reports.
func resolveTrustedProxyOrigins(t *testing.T, root *Root) (string, string) {
	t.Helper()
	s := root.CreateScope()
	t.Cleanup(func() { _ = s.Close() })

	request := httptest.NewRequest(http.MethodGet, "http://internal:8080/", nil)
	request.RemoteAddr = "10.0.0.5:4000"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "id.example")
	godi.GetRequired[accessor.HttpContextAccessor](s).SetRequest(request)

	urls := godi.GetRequired[services.ServerUrls](s)
	issuer := godi.GetRequired[services.IssuerNameService](s)
	return urls.Origin(), issuer.GetCurrent()
}

func TestTrustedProxyWiring(t *testing.T) {
	t.Run("default options keep the request origin", func(t *testing.T) {
		root, _ := newAssertionRoot(t)
		origin, issuer := resolveTrustedProxyOrigins(t, root)
		if origin != "http://internal:8080" || issuer != "http://internal:8080" {
			t.Fatalf("origin = %q, issuer = %q", origin, issuer)
		}
	})

	t.Run("trusted proxy forwards the origin", func(t *testing.T) {
		root, _ := newAssertionRoot(t)
		options := godi.GetRequired[*config_options.WicketOptions](root)
		if options.IssuerUri != "" {
			t.Fatalf("IssuerUri = %q, want unset", options.IssuerUri)
		}
		options.TrustedProxy = &config_options.TrustedProxyOptions{
			Networks: []string{"10.0.0.0/8"},
			Headers:  config_options.TrustedProxyHeaderXForwardedProto | config_options.TrustedProxyHeaderXForwardedHost,
		}
		origin, issuer := resolveTrustedProxyOrigins(t, root)
		if origin != "https://id.example" || issuer != "https://id.example" {
			t.Fatalf("origin = %q, issuer = %q", origin, issuer)
		}
	})
}
