// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"strings"
	"testing"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
)

func TestValidateUserInteractionUrls(t *testing.T) {
	cases := []struct {
		name      string
		errorUrl  string
		logoutUrl string
		rejected  string
	}{
		{name: "defaults", errorUrl: "/home/error", logoutUrl: ""},
		{name: "local path", errorUrl: "/error", logoutUrl: "/logout"},
		{name: "tilde path", errorUrl: "~/error", logoutUrl: "~/logout"},
		{name: "tilde root", errorUrl: "~/", logoutUrl: "~/"},
		{name: "absolute url", errorUrl: "https://ui.example/error", logoutUrl: "https://ui.example/logout"},
		{name: "tilde double slash", errorUrl: "~//error", rejected: "ErrorUrl"},
		{name: "tilde backslash", errorUrl: "/error", logoutUrl: `~/\logout`, rejected: "LogoutUrl"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := config_options.NewWicketOptions()
			options.UserInteraction.ErrorUrl = tc.errorUrl
			options.UserInteraction.LogoutUrl = tc.logoutUrl
			err := validateUserInteractionUrls(options)
			if tc.rejected == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), tc.rejected) {
				t.Fatalf("error %q does not name %s", err, tc.rejected)
			}
		})
	}
	t.Run("nil user interaction", func(t *testing.T) {
		options := config_options.NewWicketOptions()
		options.UserInteraction = nil
		if err := validateUserInteractionUrls(options); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := validateUserInteractionUrls(nil); err != nil {
			t.Fatalf("unexpected error for nil options: %v", err)
		}
	})
}

func userInteractionRoot(t *testing.T, errorUrl, logoutUrl string) *ServerConfig {
	t.Helper()
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	options := godi.GetRequired[*config_options.WicketOptions](root)
	if errorUrl != "" {
		options.UserInteraction.ErrorUrl = errorUrl
	}
	if logoutUrl != "" {
		options.UserInteraction.LogoutUrl = logoutUrl
	}
	cfg := root.ServerConfig()
	cfg.AllowInMemoryFallback()
	return cfg
}

func TestFreezeRejectsTildeDoubleSlashUserInteractionUrls(t *testing.T) {
	cases := []struct {
		name      string
		errorUrl  string
		logoutUrl string
		want      []string
	}{
		{name: "error url", errorUrl: "~//error", want: []string{"ErrorUrl", "~//error", `"~/path"`}},
		{name: "logout url", logoutUrl: `~/\logout`, want: []string{"LogoutUrl", `~/\logout`, `"~/path"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := userInteractionRoot(t, tc.errorUrl, tc.logoutUrl)
			text := panicText(t, cfg.Freeze)
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Fatalf("panic text %q does not contain %q", text, want)
				}
			}
		})
	}
}

func TestFreezeAcceptsUserInteractionUrls(t *testing.T) {
	cases := []struct {
		name      string
		errorUrl  string
		logoutUrl string
	}{
		{name: "defaults"},
		{name: "local path", errorUrl: "/error", logoutUrl: "/logout"},
		{name: "tilde path", errorUrl: "~/error", logoutUrl: "~/logout"},
		{name: "tilde root", errorUrl: "~/", logoutUrl: "~/"},
		{name: "absolute url", errorUrl: "https://ui.example/error", logoutUrl: "https://ui.example/logout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := userInteractionRoot(t, tc.errorUrl, tc.logoutUrl)
			cfg.Freeze()
		})
	}
}

// The check runs before the other Freeze checks: without the in-memory
// fallback declaration the store seam check would panic too, but the panic
// names the interaction address.
func TestFreezeChecksUserInteractionUrlsFirst(t *testing.T) {
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.UserInteraction.ErrorUrl = "~//error"
	cfg := root.ServerConfig()
	text := panicText(t, cfg.Freeze)
	if !strings.Contains(text, "ErrorUrl") {
		t.Fatalf("panic text %q does not name ErrorUrl", text)
	}
}

// The high security profile declared without its prerequisites makes the
// first seam check after data protection panic on its own; the interaction
// address check still wins.
func TestFreezeChecksUserInteractionUrlsBeforeHighSecurityProfile(t *testing.T) {
	cfg := userInteractionRoot(t, "~//error", "")
	cfg.EnableHighSecurityProfile()
	text := panicText(t, cfg.Freeze)
	if !strings.Contains(text, "ErrorUrl") || strings.Contains(text, "high security profile") {
		t.Fatalf("panic text %q does not come from the interaction address check", text)
	}
}
