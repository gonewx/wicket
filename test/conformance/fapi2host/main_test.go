// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestLocalReturnUrl(t *testing.T) {
	const parameter = "returnUrl"
	tests := []struct {
		name  string
		query string // raw query string, as encoded in the request URL
		want  string
		ok    bool
	}{
		{"local authorize callback", "returnUrl=%2Fauthorize%3Fx", "/authorize?x", true},
		{"local path with query", "returnUrl=" + url.QueryEscape("/connect/authorize/callback?client_id=a&scope=openid"), "/connect/authorize/callback?client_id=a&scope=openid", true},
		{"backslash inside path", "returnUrl=/a%5Cb", "/a\\b", true},
		{"missing", "", "", false},
		{"absolute url", "returnUrl=https://evil.example/", "https://evil.example/", false},
		{"protocol relative", "returnUrl=//x", "//x", false},
		{"three slashes", "returnUrl=///x", "///x", false},
		{"backslash prefix", "returnUrl=/%5Cx", "/\\x", false},
		{"tab bypass to evil", "returnUrl=/%09/evil.example", "/\t/evil.example", false},
		{"tab bypass", "returnUrl=/%09/x", "/\t/x", false},
		{"line feed", "returnUrl=/%0A/x", "/\n/x", false},
		{"c1 control", "returnUrl=/%C2%85x", "/\u0085x", false},
		{"invalid escape", "returnUrl=/%25zz", "/%zz", false},
		{"backslash after dot segment", "returnUrl=/./%5Cevil.example", "/./\\evil.example", false},
		{"backslash after dot-dot segment", "returnUrl=/a/../%5Cevil.example", "/a/../\\evil.example", false},
		{"backslash after fragment and dot-dot", "returnUrl=/a%23/../%5Cevil.example", "/a#/../\\evil.example", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := "/login"
			if tt.query != "" {
				target += "?" + tt.query
			}
			r := httptest.NewRequest("GET", target, nil)
			got, ok := localReturnUrl(r, parameter)
			if got != tt.want || ok != tt.ok {
				t.Errorf("localReturnUrl(%q) = %q, %v; want %q, %v", tt.query, got, ok, tt.want, tt.ok)
			}
		})
	}
}
