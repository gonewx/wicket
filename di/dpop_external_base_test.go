// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/pushedauth"
)

func TestSetDPoPExternalBaseUrl(t *testing.T) {
	accepted := map[string]string{
		"origin":                  "https://as.example",
		"origin trailing slash":   "https://as.example/",
		"prefix":                  "https://as.example/auth",
		"prefix trailing slash":   "https://as.example/auth/",
		"surrounding white space": "  https://as.example/auth/  ",
		"plain http with a port":  "http://as.example:8080/auth",
		"upper case scheme":       "HTTPS://as.example/auth",
	}
	want := map[string]string{
		"origin":                  "https://as.example",
		"origin trailing slash":   "https://as.example",
		"prefix":                  "https://as.example/auth",
		"prefix trailing slash":   "https://as.example/auth",
		"surrounding white space": "https://as.example/auth",
		"plain http with a port":  "http://as.example:8080/auth",
		"upper case scheme":       "HTTPS://as.example/auth",
	}
	for name, value := range accepted {
		t.Run(name, func(t *testing.T) {
			_, cfg := newAssertionRoot(t)
			cfg.SetDPoPExternalBaseUrl(value)
			if got := cfg.DPoPExternalBaseUrl(); got != want[name] {
				t.Fatalf("DPoPExternalBaseUrl = %q, want %q", got, want[name])
			}
		})
	}

	t.Run("empty leaves the base unset", func(t *testing.T) {
		_, cfg := newAssertionRoot(t)
		cfg.SetDPoPExternalBaseUrl("https://as.example")
		cfg.SetDPoPExternalBaseUrl("   ")
		if got := cfg.DPoPExternalBaseUrl(); got != "" {
			t.Fatalf("DPoPExternalBaseUrl = %q", got)
		}
	})

	t.Run("nil configuration", func(t *testing.T) {
		var cfg *ServerConfig
		if got := cfg.DPoPExternalBaseUrl(); got != "" {
			t.Fatalf("DPoPExternalBaseUrl = %q", got)
		}
	})

	for _, value := range []string{
		"ftp://x",
		"/rel",
		"as.example/auth",
		"https://h/?q",
		"https://h/?",
		"https://h/#f",
		"https://h/#",
		"https://u@h",
		"https://u:p@h/auth",
		"https:opaque",
		"https://",
		"https://:443",
		"https://h/%zz",
	} {
		t.Run("refuses "+value, func(t *testing.T) {
			_, cfg := newAssertionRoot(t)
			text := panicText(t, func() { cfg.SetDPoPExternalBaseUrl(value) })
			if !strings.Contains(text, "SetDPoPExternalBaseUrl") || !strings.Contains(text, value) {
				t.Fatalf("panic text %q", text)
			}
		})
	}
}

func TestSetDPoPExternalBaseUrlPanicsAfterFreeze(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.Freeze()
	text := panicText(t, func() { cfg.SetDPoPExternalBaseUrl("https://as.example") })
	if !strings.Contains(text, "SetDPoPExternalBaseUrl") || !strings.Contains(text, "after Freeze") {
		t.Fatalf("panic text %q", text)
	}
}

// heldExternalBase reads the trusted external base a handler's DPoP state
// holds; ok is false when the handler holds no DPoP state.
func heldExternalBase(handler any) (base string, ok bool) {
	held := reflect.ValueOf(handler).Elem().FieldByName("dpop")
	if held.IsNil() {
		return "", false
	}
	return held.Elem().FieldByName("externalBase").String(), true
}

func TestDPoPExternalBaseUrlReachesTheHandlers(t *testing.T) {
	cases := map[string]struct {
		enableDPoP bool
		base       string
		want       string
	}{
		"DPoP with a base":    {enableDPoP: true, base: "https://as.example/auth/", want: "https://as.example/auth"},
		"DPoP without a base": {enableDPoP: true},
		"base without DPoP":   {base: "https://as.example/auth"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
			if tc.enableDPoP {
				cfg.EnableDPoP(dpop.Options{})
			}
			cfg.SetDPoPExternalBaseUrl(tc.base)
			cfg.Freeze()

			for handlerName, handler := range map[string]any{
				"token":    godi.GetRequired[*handlers.TokenHandler](root),
				"PAR":      godi.GetRequired[*handlers.PushedAuthorizationRequestHandler](root),
				"userinfo": godi.GetRequired[*handlers.UserInfoHandler](root),
			} {
				base, ok := heldExternalBase(handler)
				if ok != tc.enableDPoP {
					t.Fatalf("%s handler holds DPoP %v, want %v", handlerName, ok, tc.enableDPoP)
				}
				if base != tc.want {
					t.Fatalf("%s handler external base %q, want %q", handlerName, base, tc.want)
				}
			}
		})
	}
}
