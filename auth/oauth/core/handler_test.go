// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/gonewx/wicket"

	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
)

func TestOptionsValidation(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure func(*oauthcore.Options)
		wantErr   string
		// wantPrefix asserts the core-layer "oauth: " prefix; false for cases intercepted by RemoteOptions.
		wantPrefix bool
	}{
		"rejects empty client id": {
			configure: func(o *oauthcore.Options) {
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: ClientId must be provided",
			wantPrefix: true,
		},
		"rejects empty client secret": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: ClientSecret must be provided",
			wantPrefix: true,
		},
		"rejects empty authorization endpoint": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: AuthorizationEndpoint must be provided",
			wantPrefix: true,
		},
		"rejects empty token endpoint": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: TokenEndpoint must be provided",
			wantPrefix: true,
		},
		"rejects empty callback path": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
			},
			wantErr:    "The CallbackPath option must be provided. ",
			wantPrefix: false,
		},
		"rejects blank client id": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("   ")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: ClientId must be provided",
			wantPrefix: true,
		},
		"rejects blank client secret": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("   ")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: ClientSecret must be provided",
			wantPrefix: true,
		},
		"rejects blank authorization endpoint": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("   ")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: AuthorizationEndpoint must be provided",
			wantPrefix: true,
		},
		"rejects blank token endpoint": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("   ")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr:    "oauth: TokenEndpoint must be provided",
			wantPrefix: true,
		},
		"rejects blank callback path": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("   ")
			},
			wantErr:    "The CallbackPath option must be provided. ",
			wantPrefix: false,
		},
		"accepts valid options": {
			configure: func(o *oauthcore.Options) {
				o.SetClientId("client-id")
				o.SetClientSecret("secret")
				o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
				o.SetTokenEndpoint("https://auth.example.com/token")
				o.SetCallbackPath("/oauth-callback")
			},
			wantErr: "",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := oauthcore.NewOptions()
			tc.configure(opts)
			err := opts.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
			} else {
				if err == nil {
					t.Fatal("expected validation error, got nil")
				}
				if !contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
				}
				if !errors.Is(err, wicket.ArgumentNullException) {
					t.Fatalf("expected error wrapping ArgumentNullException, got %v", err)
				}
				if contains(err.Error(), "Exception_") {
					t.Fatalf("error %q must not carry legacy Exception_ text", err.Error())
				}
				if tc.wantPrefix && !strings.HasPrefix(err.Error(), "oauth: ") {
					t.Fatalf("error %q must carry the oauth: prefix", err.Error())
				}
			}
		})
	}
}

// TestOptionsValidateBlankCallbackPathSingleMessage checks that an empty and a
// whitespace-only CallbackPath are both rejected by RemoteOptions.Validate with
// the same auth/core message, never an oauth: prefixed one (DW-488).
func TestOptionsValidateBlankCallbackPathSingleMessage(t *testing.T) {
	t.Parallel()

	validate := func(callbackPath string) error {
		o := oauthcore.NewOptions()
		o.SetClientId("client-id")
		o.SetClientSecret("secret")
		o.SetAuthorizationEndpoint("https://auth.example.com/authorize")
		o.SetTokenEndpoint("https://auth.example.com/token")
		o.SetCallbackPath(callbackPath)
		return o.Validate()
	}

	emptyErr := validate("")
	blankErr := validate("   ")
	for _, err := range []error{emptyErr, blankErr} {
		if err == nil {
			t.Fatal("expected validation error, got nil")
		}
		if !strings.HasPrefix(err.Error(), "The CallbackPath option must be provided. ") {
			t.Fatalf("unexpected error %q", err.Error())
		}
		if strings.HasPrefix(err.Error(), "oauth: ") {
			t.Fatalf("error %q must not carry the oauth: prefix", err.Error())
		}
		if !errors.Is(err, wicket.ArgumentNullException) {
			t.Fatalf("expected error wrapping ArgumentNullException, got %v", err)
		}
	}
	if emptyErr.Error() != blankErr.Error() {
		t.Fatalf("empty and blank CallbackPath messages differ: %q vs %q", emptyErr.Error(), blankErr.Error())
	}
}

// TestOptionsValidateCallbackPathShapeDelegation checks that Options.Validate
// returns the auth/core error for a malformed CallbackPath unchanged, before its
// own required field checks (DW-528, DW-541, DW-549, DW-550).
func TestOptionsValidateCallbackPathShapeDelegation(t *testing.T) {
	t.Parallel()

	for _, callbackPath := range []string{" /cb", "/cb\n", "cb", "/cb?x=1", "/cb#f", "/a%20b", "/a\tb", "/cb;v", "/cb\xff", "/a\\b", "/a/../cb"} {
		o := oauthcore.NewOptions()
		o.SetCallbackPath(callbackPath)

		err := o.Validate()
		coreErr := o.RemoteOptions.Validate()
		if err == nil || coreErr == nil {
			t.Fatalf("CallbackPath %q: expected validation errors, got %v and %v", callbackPath, err, coreErr)
		}
		if err.Error() != coreErr.Error() {
			t.Fatalf("CallbackPath %q: expected error %q, got %q", callbackPath, coreErr.Error(), err.Error())
		}
		if !errors.Is(err, wicket.ArgumentException) {
			t.Fatalf("CallbackPath %q: expected error wrapping ArgumentException, got %v", callbackPath, err)
		}
	}
}

func TestRemoteOptionsValidation(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		scheme  string
		wantErr bool
	}{
		"rejects sign-in scheme same as handler scheme": {
			scheme:  "oauth-scheme",
			wantErr: true,
		},
		"accepts different sign-in scheme": {
			scheme:  "cookie-scheme",
			wantErr: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := oauthcore.NewOptions()
			opts.SetClientId("id")
			opts.SetClientSecret("secret")
			opts.SetAuthorizationEndpoint("https://example.com/auth")
			opts.SetTokenEndpoint("https://example.com/token")
			opts.SetCallbackPath("/callback")
			opts.SetSignInScheme(tc.scheme)

			err := opts.ValidateByScheme("oauth-scheme")
			if tc.wantErr && err == nil {
				t.Fatal("expected validation error for same sign-in scheme")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestOptionsDefaultValues(t *testing.T) {
	t.Parallel()

	opts := oauthcore.NewOptions()
	if opts.BackchannelTimeout().Seconds() != 60 {
		t.Fatalf("expected default backchannel timeout 60s, got %v", opts.BackchannelTimeout())
	}
	if opts.ReturnUrlParameter() != "ReturnUrl" {
		t.Fatalf("expected default return url parameter 'ReturnUrl', got %q", opts.ReturnUrlParameter())
	}
	if opts.RemoteAuthenticationTimeout().Minutes() != 15 {
		t.Fatalf("expected default remote auth timeout 15min, got %v", opts.RemoteAuthenticationTimeout())
	}
	if opts.SaveTokens() {
		t.Fatal("expected SaveTokens default false")
	}
	if opts.UsePkce() {
		t.Fatal("expected UsePkce default false")
	}
}

func TestClaimActionsManagement(t *testing.T) {
	t.Parallel()

	opts := oauthcore.NewOptions()
	if len(opts.ClaimActions()) != 0 {
		t.Fatal("expected empty claim actions initially")
	}

	opts.AddScope("openid")
	opts.AddScope("profile")
	opts.AddScope("openid")

	if len(opts.Scope()) != 2 {
		t.Fatalf("expected 2 unique scopes, got %d", len(opts.Scope()))
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsSubstr(s, substr))
}

func containsSubstr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
