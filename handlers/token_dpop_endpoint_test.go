// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
)

// serverUrlsScope is a request scope resolving only services.ServerUrls.
type serverUrlsScope struct{ urls services.ServerUrls }

func (s serverUrlsScope) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[services.ServerUrls]() {
		return s.urls
	}
	return nil
}
func (s serverUrlsScope) IsService(t reflect.Type) bool {
	return t == reflect.TypeFor[services.ServerUrls]()
}
func (serverUrlsScope) IsKeyedService(reflect.Type, any) bool    { return false }
func (serverUrlsScope) GetKeyedService(reflect.Type, any) any    { return nil }
func (serverUrlsScope) GetKeyedServices(reflect.Type, any) []any { return nil }
func (serverUrlsScope) CreateScope() godi.Scope                  { return nil }
func (serverUrlsScope) Close() error                             { return nil }

// TestRequestEndpointUriFromServerUrls covers the derivation from the base
// URL of the request scope's ServerUrls, which carries a trailing slash.
func TestRequestEndpointUriFromServerUrls(t *testing.T) {
	t.Parallel()
	cases := map[string]struct{ target, want string }{
		"plain path":   {"http://other/connect/token", "http://internal/connect/token"},
		"escaped path": {"http://other/a%2Fb", "http://internal/a%2Fb"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodPost, tc.target, nil)
			scope := serverUrlsScope{urls: &fakeServerUrls{base: "http://internal/"}}
			request = request.WithContext(hosting.ContextWithScope(request.Context(), scope))
			if got := requestEndpointUri("", request); got != tc.want {
				t.Fatalf("requestEndpointUri = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRequestEndpointUri(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		base   string
		target string
		tls    bool
		want   string
	}{
		"derived from the request":        {target: "http://internal:8080/connect/token", want: "http://internal:8080/connect/token"},
		"derived over TLS":                {target: "https://as.example/connect/token", tls: true, want: "https://as.example/connect/token"},
		"derived keeps the escaped path":  {target: "http://internal/a%2Fb", want: "http://internal/a%2Fb"},
		"external base":                   {base: "https://as.example/auth", target: "http://internal:8080/connect/token", want: "https://as.example/auth/connect/token"},
		"external base trailing slash":    {base: "https://as.example/auth/", target: "http://internal:8080/connect/token", want: "https://as.example/auth/connect/token"},
		"external base keeps the escaped": {base: "https://as.example/auth", target: "http://internal/a%2Fb", want: "https://as.example/auth/a%2Fb"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodPost, tc.target, nil)
			if tc.tls {
				request.TLS = &tls.ConnectionState{}
			} else {
				request.TLS = nil
			}
			if got := requestEndpointUri(tc.base, request); got != tc.want {
				t.Fatalf("requestEndpointUri = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSetDPoPExternalBaseUrlRequiresSetDPoP(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(){
		"token":    func() { (&TokenHandler{}).SetDPoPExternalBaseUrl("https://as.example") },
		"PAR":      func() { (&PushedAuthorizationRequestHandler{}).SetDPoPExternalBaseUrl("https://as.example") },
		"userinfo": func() { (&UserInfoHandler{}).SetDPoPExternalBaseUrl("https://as.example") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			set()
		})
	}
}
