// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	optspkg "github.com/gonewx/wicket/di/options"
)

// TestExternalLoginSeeOtherRedirectsWiring proves the ServerConfig switch
// reaches auth.Options.UseSeeOtherRedirects through the generated container:
// unset it stays false, and a value set on the config is read by the options
// resolved afterwards.
func TestExternalLoginSeeOtherRedirectsWiring(t *testing.T) {
	cases := map[string]struct {
		set  bool
		want bool
	}{
		"default leaves the switch off": {set: false, want: false},
		"setter turns the switch on":    {set: true, want: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := newAssertionRoot(t)
			if tc.set {
				cfg.SetExternalLoginSeeOtherRedirects(true)
			}
			if got := cfg.ExternalLoginSeeOtherRedirects(); got != tc.want {
				t.Fatalf("ExternalLoginSeeOtherRedirects() = %v, want %v", got, tc.want)
			}
			scope := root.CreateScope()
			t.Cleanup(func() { _ = scope.Close() })
			opts, err := godi.GetRequired[optspkg.Options[*auth.Options]](scope).Value()
			if err != nil {
				t.Fatalf("auth options: %v", err)
			}
			if opts.UseSeeOtherRedirects != tc.want {
				t.Fatalf("auth.Options.UseSeeOtherRedirects = %v, want %v", opts.UseSeeOtherRedirects, tc.want)
			}
		})
	}

	var nilConfig *ServerConfig
	if nilConfig.ExternalLoginSeeOtherRedirects() {
		t.Fatal("nil ServerConfig reports the switch on")
	}
}
