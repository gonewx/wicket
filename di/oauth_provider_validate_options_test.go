// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
)

// TestOAuthProviderOptionsValidatedByScheme verifies the container validates
// Google/Facebook options resolved under their scheme names (the path a
// handler's Initialize takes), while the default options name and NewRoot
// itself stay unaffected for hosts that never configure these providers.
func TestOAuthProviderOptionsValidatedByScheme(t *testing.T) {
	t.Parallel()

	root, err := di.NewRoot()
	if err != nil {
		t.Fatalf("construct root: %v", err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Fatalf("close root: %v", err)
		}
	})

	cases := map[string]struct {
		get      func(name string) error
		scheme   string
		validate func() error
	}{
		"google": {
			get: func(name string) error {
				_, err := godi.GetRequired[optspkg.OptionsMonitor[*google.Options]](root).Get(name)
				return err
			},
			scheme: wicket.GoogleAuthenticationScheme,
			validate: func() error {
				o := google.NewOptions()
				o.SetClientId("client-id")
				o.SetClientSecret("client-secret")
				return godi.GetRequired[optspkg.ValidateOptions[*google.Options]](root).Validate(wicket.GoogleAuthenticationScheme, o)
			},
		},
		"facebook": {
			get: func(name string) error {
				_, err := godi.GetRequired[optspkg.OptionsMonitor[*facebook.Options]](root).Get(name)
				return err
			},
			scheme: wicket.FacebookAuthenticationScheme,
			validate: func() error {
				o := facebook.NewOptions()
				o.SetAppId("app-id")
				o.SetAppSecret("app-secret")
				return godi.GetRequired[optspkg.ValidateOptions[*facebook.Options]](root).Validate(wicket.FacebookAuthenticationScheme, o)
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := tc.get(tc.scheme)
			if err == nil {
				t.Fatalf("Get(%q) without credentials: want validation error, got nil", tc.scheme)
			}
			if !errors.Is(err, wicket.ArgumentNullException) {
				t.Fatalf("Get(%q) error = %v, want wrapping ArgumentNullException", tc.scheme, err)
			}

			if err := tc.get(""); err != nil {
				t.Fatalf("Get(default name) error = %v, want nil", err)
			}

			if err := tc.validate(); err != nil {
				t.Fatalf("validate options with credentials: %v", err)
			}

			handler, ok := godi.GetKeyed[auth.Handler](root, tc.scheme)
			if !ok || handler == nil {
				t.Fatalf("keyed auth.Handler for %q did not resolve", tc.scheme)
			}
			req := httptest.NewRequest(http.MethodGet, "http://testhost/challenge", nil)
			err = handler.Initialize(req, httptest.NewRecorder(), &auth.Scheme{Name: tc.scheme})
			if !errors.Is(err, wicket.ArgumentNullException) {
				t.Fatalf("handler Initialize(%q) error = %v, want wrapping ArgumentNullException", tc.scheme, err)
			}
		})
	}
}
