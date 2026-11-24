// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
)

var userInteractionUrlFields = []string{"LoginUrl", "ConsentUrl", "ErrorUrl", "LogoutUrl", "DeviceVerificationUrl"}

// setUserInteractionUrl sets the named interaction address on options.
func setUserInteractionUrl(t *testing.T, options *config_options.WicketOptions, field, value string) {
	t.Helper()
	ui := options.UserInteraction
	switch field {
	case "LoginUrl":
		ui.LoginUrl = value
	case "ConsentUrl":
		ui.ConsentUrl = value
	case "ErrorUrl":
		ui.ErrorUrl = value
	case "LogoutUrl":
		ui.LogoutUrl = value
	case "DeviceVerificationUrl":
		ui.DeviceVerificationUrl = value
	default:
		t.Fatalf("unknown interaction address field %q", field)
	}
}

var acceptedUserInteractionUrls = []string{
	"/x",
	"https://ui.example/x",
	"",
	// Values not starting with "~" are out of scope even when not local.
	"//host/x",
	`/\host`,
}

// tildeLocalUserInteractionUrls are local "~/" values: accepted for every
// interaction address except DeviceVerificationUrl, which the device
// authorization response does not resolve against the base URL.
var tildeLocalUserInteractionUrls = []string{"~/x", "~/", "~/device"}

var rejectedUserInteractionUrls = []string{
	"~//x",
	`~/\x`,
	"~",
	"~error",
	`~\error`,
	"~/a\x00b",
	"~/a\x7fb",
	" ~/error",
	"\t~//x",
}

func TestValidateUserInteractionUrls(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		if err := validateUserInteractionUrls(config_options.NewWicketOptions()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	for _, field := range userInteractionUrlFields {
		for _, value := range acceptedUserInteractionUrls {
			t.Run(fmt.Sprintf("%s accepts %q", field, value), func(t *testing.T) {
				options := config_options.NewWicketOptions()
				setUserInteractionUrl(t, options, field, value)
				if err := validateUserInteractionUrls(options); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
		for _, value := range tildeLocalUserInteractionUrls {
			if field == "DeviceVerificationUrl" {
				continue
			}
			t.Run(fmt.Sprintf("%s accepts %q", field, value), func(t *testing.T) {
				options := config_options.NewWicketOptions()
				setUserInteractionUrl(t, options, field, value)
				if err := validateUserInteractionUrls(options); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
		rejected := rejectedUserInteractionUrls
		if field == "DeviceVerificationUrl" {
			rejected = append(append([]string(nil), rejected...), tildeLocalUserInteractionUrls...)
		}
		for _, value := range rejected {
			t.Run(fmt.Sprintf("%s rejects %q", field, value), func(t *testing.T) {
				options := config_options.NewWicketOptions()
				setUserInteractionUrl(t, options, field, value)
				err := validateUserInteractionUrls(options)
				if err == nil {
					t.Fatal("no error")
				}
				want := fmt.Sprintf("UserInteraction.%s \"%s\"", field, value)
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not contain %q", err, want)
				}
			})
		}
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

// userInteractionRoot builds a root whose materialized WicketOptions carry the
// given interaction addresses, keyed by field name.
func userInteractionRoot(t *testing.T, urls map[string]string) *ServerConfig {
	t.Helper()
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	options := godi.GetRequired[*config_options.WicketOptions](root)
	for field, value := range urls {
		setUserInteractionUrl(t, options, field, value)
	}
	cfg := root.ServerConfig()
	cfg.AllowInMemoryFallback()
	return cfg
}

func TestFreezeRejectsNonLocalTildeUserInteractionUrls(t *testing.T) {
	cases := []struct {
		field string
		value string
	}{
		{"ErrorUrl", "~//error"},
		{"LogoutUrl", `~/\logout`},
		{"LoginUrl", "~//login"},
		{"ConsentUrl", "~//consent"},
		{"DeviceVerificationUrl", "~//device"},
		{"ErrorUrl", "~error"},
		{"LoginUrl", "~/a\x00b"},
		{"ConsentUrl", " ~/consent"},
		{"DeviceVerificationUrl", "\t~//device"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s %q", tc.field, tc.value), func(t *testing.T) {
			cfg := userInteractionRoot(t, map[string]string{tc.field: tc.value})
			text := panicText(t, cfg.Freeze)
			hint := `"~/path"`
			if tc.field == "DeviceVerificationUrl" {
				hint = `write it as "/path"`
				if strings.Contains(text, `"~/path"`) {
					t.Fatalf("panic text %q suggests \"~/path\" for %s", text, tc.field)
				}
			} else if strings.Contains(text, `"/path"`) {
				t.Fatalf("panic text %q suggests \"/path\" for %s", text, tc.field)
			}
			for _, want := range []string{"UserInteraction." + tc.field, `"` + tc.value + `"`, hint} {
				if !strings.Contains(text, want) {
					t.Fatalf("panic text %q does not contain %q", text, want)
				}
			}
		})
	}
}

func TestFreezeAcceptsUserInteractionUrls(t *testing.T) {
	cases := []struct {
		name  string
		value string
		// tildeLocal values are accepted for every field but DeviceVerificationUrl.
		tildeLocal bool
	}{
		{name: "defaults"},
		{name: "local path", value: "/x"},
		{name: "tilde path", value: "~/x", tildeLocal: true},
		{name: "tilde root", value: "~/", tildeLocal: true},
		{name: "absolute url", value: "https://ui.example/x"},
		{name: "protocol relative", value: "//host/x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			urls := map[string]string{}
			if tc.value != "" {
				for _, field := range userInteractionUrlFields {
					if tc.tildeLocal && field == "DeviceVerificationUrl" {
						continue
					}
					urls[field] = tc.value
				}
			}
			cfg := userInteractionRoot(t, urls)
			cfg.Freeze()
		})
	}
}

// DeviceVerificationUrl is appended to the base URL without resolving "~/", so
// Freeze rejects it whenever it starts with "~", local "~/" values included.
func TestFreezeRejectsTildeDeviceVerificationUrl(t *testing.T) {
	for _, value := range []string{"~/device", "~/x", "~/"} {
		t.Run(value, func(t *testing.T) {
			cfg := userInteractionRoot(t, map[string]string{"DeviceVerificationUrl": value})
			text := panicText(t, cfg.Freeze)
			for _, want := range []string{`UserInteraction.DeviceVerificationUrl "` + value + `"`, `write it as "/path"`} {
				if !strings.Contains(text, want) {
					t.Fatalf("panic text %q does not contain %q", text, want)
				}
			}
			for _, unwanted := range []string{`"~/path"`, "is not a local address"} {
				if strings.Contains(text, unwanted) {
					t.Fatalf("panic text %q contains %q", text, unwanted)
				}
			}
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
	cfg := userInteractionRoot(t, map[string]string{"ErrorUrl": "~//error"})
	cfg.EnableHighSecurityProfile()
	text := panicText(t, cfg.Freeze)
	if !strings.Contains(text, "ErrorUrl") || strings.Contains(text, "high security profile") {
		t.Fatalf("panic text %q does not come from the interaction address check", text)
	}
}
