// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package cibaping

import (
	"strings"
	"testing"
)

func TestValidToken(t *testing.T) {
	t.Parallel()

	for token, want := range map[string]bool{
		"":                        false,
		"a":                       true,
		"aZ09-._~+/":              true,
		"abc==":                   true,
		"=":                       false,
		"a=b":                     false,
		"a b":                     false,
		"a\r\nX-Injected: 1":      false,
		"a\n":                     false,
		"\"quoted\"":              false,
		"é":                       false,
		strings.Repeat("a", 1024): true,
		strings.Repeat("a", 1025): false,
	} {
		if got := ValidToken(token); got != want {
			t.Errorf("ValidToken(%.20q) = %t, want %t", token, got, want)
		}
	}
}

func TestValidEndpoint(t *testing.T) {
	t.Parallel()

	for endpoint, want := range map[string]bool{
		"https://client.example":               true,
		"HTTPS://client.example/ping?tenant=1": true,
		"https://127.0.0.1:8443/ping":          true,
		"":                                     false,
		"/ping":                                false,
		"client.example/ping":                  false,
		"//client.example/ping":                false,
		"http://client.example/ping":           false,
		"https:///ping":                        false,
		"https://:443/ping":                    false,
		"https:client.example":                 false,
		"https://client.example/\x7f":          false,
	} {
		if got := ValidEndpoint(endpoint); got != want {
			t.Errorf("ValidEndpoint(%q) = %t, want %t", endpoint, got, want)
		}
	}
}
