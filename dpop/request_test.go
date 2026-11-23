// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthorizationToken(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		header    string
		token     string
		found     bool
		malformed bool
	}{
		"DPoP scheme":             {header: "DPoP abc.def", token: "abc.def", found: true},
		"lower case scheme":       {header: "dpop abc", token: "abc", found: true},
		"upper case scheme":       {header: "DPOP abc", token: "abc", found: true},
		"several spaces":          {header: "DPoP   abc", token: "abc", found: true},
		"surrounding spaces":      {header: "  DPoP abc  ", token: "abc", found: true},
		"scheme only":             {header: "DPoP", found: true, malformed: true},
		"scheme and spaces":       {header: "DPoP   ", found: true, malformed: true},
		"token with a space":      {header: "DPoP abc def", found: true, malformed: true},
		"token with a tab":        {header: "DPoP abc\tdef", found: true, malformed: true},
		"token with a vertical":   {header: "DPoP abc\vdef", found: true, malformed: true},
		"token with a form feed":  {header: "DPoP abc\fdef", found: true, malformed: true},
		"bearer scheme":           {header: "Bearer abc"},
		"no header":               {header: ""},
		"scheme prefix only":      {header: "DPoPabc"},
		"tab after the scheme":    {header: "DPoP\tabc"},
		"scheme in another order": {header: "abc DPoP"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodGet, "https://wicket.test/connect/userinfo", nil)
			if tc.header != "" {
				request.Header.Set("Authorization", tc.header)
			}
			token, found, malformed := AuthorizationToken(request)
			if token != tc.token || found != tc.found || malformed != tc.malformed {
				t.Fatalf("= %q %v %v, want %q %v %v", token, found, malformed, tc.token, tc.found, tc.malformed)
			}
		})
	}
}

func TestRequestOrigin(t *testing.T) {
	t.Parallel()
	plain := httptest.NewRequest(http.MethodGet, "http://internal:8080/connect/token", nil)
	if got := RequestOrigin(plain); got != "http://internal:8080" {
		t.Fatalf("plain RequestOrigin = %q", got)
	}
	secure := httptest.NewRequest(http.MethodGet, "https://as.example/connect/token", nil)
	secure.TLS = &tls.ConnectionState{}
	if got := RequestOrigin(secure); got != "https://as.example" {
		t.Fatalf("TLS RequestOrigin = %q", got)
	}
}

func TestEndpointUri(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		base, target, want string
	}{
		"origin":                   {"https://as.example", "/connect/token", "https://as.example/connect/token"},
		"origin trailing slash":    {"https://as.example/", "/connect/token", "https://as.example/connect/token"},
		"prefix":                   {"https://as.example/auth", "/connect/token", "https://as.example/auth/connect/token"},
		"prefix trailing slash":    {"https://as.example/auth/", "/connect/token", "https://as.example/auth/connect/token"},
		"prefix several slashes":   {"https://as.example/auth//", "/connect/token", "https://as.example/auth/connect/token"},
		"root path":                {"https://as.example/auth/", "/", "https://as.example/auth/"},
		"encoded slash kept":       {"https://as.example", "/a%2Fb", "https://as.example/a%2Fb"},
		"encoded space kept":       {"https://as.example/auth", "/a%20b", "https://as.example/auth/a%20b"},
		"query dropped":            {"https://as.example", "/connect/token?x=1", "https://as.example/connect/token"},
		"mutual TLS alias path":    {"https://as.example/auth", "/connect/mtls/token", "https://as.example/auth/connect/mtls/token"},
		"plain origin with a port": {"http://internal:8080", "/connect/userinfo", "http://internal:8080/connect/userinfo"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequest(http.MethodPost, tc.target, nil)
			if got := EndpointUri(tc.base, request); got != tc.want {
				t.Fatalf("EndpointUri(%q, %q) = %q, want %q", tc.base, tc.target, got, tc.want)
			}
		})
	}
}

func TestEndpointUriEmptyPath(t *testing.T) {
	t.Parallel()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.URL.Path, request.URL.RawPath = "", ""
	if got := EndpointUri("https://as.example/auth/", request); got != "https://as.example/auth/" {
		t.Fatalf("EndpointUri = %q", got)
	}
}

func TestJudgeBinding(t *testing.T) {
	t.Parallel()
	proof := &Proof{Thumbprint: "thumb-a"}
	cases := map[string]struct {
		proof      *Proof
		thumbprint string
		bound      bool
		want       BindingVerdict
	}{
		"bearer unbound":      {nil, "", false, BindingAccepted},
		"bearer bound":        {nil, "thumb-a", true, BindingBoundAsBearer},
		"proof unbound":       {proof, "", false, BindingNotBound},
		"proof matching key":  {proof, "thumb-a", true, BindingAccepted},
		"proof another key":   {proof, "thumb-b", true, BindingThumbprintMismatch},
		"proof empty bound":   {proof, "", true, BindingThumbprintMismatch},
		"proof without a key": {&Proof{}, "thumb-a", true, BindingThumbprintMismatch},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := JudgeBinding(tc.proof, tc.thumbprint, tc.bound); got != tc.want {
				t.Fatalf("JudgeBinding = %d, want %d", got, tc.want)
			}
		})
	}
}
