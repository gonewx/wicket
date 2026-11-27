// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dynamicscheme_test

import (
	"errors"
	"testing"

	"github.com/gonewx/wicket/dynamicscheme"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// TestStoreErrRedactionResolver drives each provider store call of the
// exported Resolver methods into an echoing failure and checks that the
// returned error names the operation and the store error's type only, never
// the scheme, the provider configuration or the echo marker, while errors.Is
// still reaches the store error (DW-614). Caching is off, so every read loads
// from the store.
func TestStoreErrRedactionResolver(t *testing.T) {
	t.Parallel()

	const (
		scheme = "storeerr-scheme-91c2"
		secret = "storeerr-client-secret-5d0e"
	)
	provider := &dynamicscheme.Provider{
		Scheme:   scheme,
		Enabled:  true,
		Protocol: "oidc",
		Config:   map[string]string{"client_secret": secret},
	}

	for _, tc := range []struct {
		entry  string
		method string
		call   func(*dynamicscheme.Resolver) error
		want   string
	}{
		{
			entry:  "Resolver.Get",
			method: "AllProviders",
			call: func(r *dynamicscheme.Resolver) error {
				_, _, err := r.Get(scheme)
				return err
			},
			want: "load dynamic providers: *storeerrecho.Error",
		},
		{
			entry:  "Resolver.All",
			method: "AllProviders",
			call: func(r *dynamicscheme.Resolver) error {
				_, err := r.All()
				return err
			},
			want: "load dynamic providers: *storeerrecho.Error",
		},
		{
			entry:  "Resolver.Register",
			method: "PutProvider",
			call:   func(r *dynamicscheme.Resolver) error { return r.Register(provider) },
			want:   "put dynamic provider: *storeerrecho.Error",
		},
		{
			entry:  "Resolver.Remove",
			method: "DeleteProvider",
			call:   func(r *dynamicscheme.Resolver) error { return r.Remove(scheme) },
			want:   "delete dynamic provider: *storeerrecho.Error",
		},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			t.Parallel()

			store := &storeerrecho.DynamicschemeProviderStore{
				Inner: dynamicscheme.NewMemoryStore(),
				Fail:  storeerrecho.Only(tc.method),
			}
			err := tc.call(dynamicscheme.NewResolver(store, nil, true, 0))
			if err == nil {
				t.Fatalf("%s did not surface the %s failure", tc.entry, tc.method)
			}
			if failed := store.Failed(); len(failed) != 1 || failed[0] != tc.method {
				t.Fatalf("failed = %v, want [%s]", failed, tc.method)
			}
			if !errors.Is(err, storeerrecho.ErrEcho) {
				t.Fatalf("errors.Is(%v, ErrEcho) = false", err)
			}
			if leaks := storeerrecho.Leaks(err.Error(), scheme, secret); len(leaks) > 0 {
				t.Fatalf("error %q leaks %v", err, leaks)
			}
			if err.Error() != tc.want {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
		})
	}
}
