// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gonewx/wicket/clientregistration"
	"github.com/gonewx/wicket/di"
	storage_memory "github.com/gonewx/wicket/storage/memory"
)

func panicText(t *testing.T, action func()) (text string) {
	t.Helper()
	defer func() {
		recovered := recover()
		if recovered == nil {
			t.Fatal("no panic")
		}
		text = fmt.Sprint(recovered)
	}()
	action()
	return ""
}

func TestEnable(t *testing.T) {
	t.Parallel()
	open := clientregistration.Options{Admission: clientregistration.OpenRegistration()}

	t.Run("Freeze fails without the client registration store, in-memory fallback or not", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		cfg.AllowInMemoryFallback()
		clientregistration.Enable(cfg, open)
		text := panicText(t, cfg.Freeze)
		if !strings.Contains(text, "client registration store") {
			t.Fatalf("panic %q does not name the client registration store seam", text)
		}
	})
	t.Run("Freeze succeeds with the client registration store", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		cfg.AllowInMemoryFallback()
		cfg.SetClientRegistrationStore(storage_memory.NewMemoryClientRegistrationStore())
		clientregistration.Enable(cfg, open)
		cfg.Freeze()
		if !cfg.ClientRegistrationEnabled() {
			t.Fatal("not enabled")
		}
	})
	t.Run("the server configuration is the only switch", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		if cfg.ClientRegistrationEnabled() {
			t.Fatal("enabled before Enable")
		}
		clientregistration.Enable(cfg, open)
		if !cfg.ClientRegistrationEnabled() {
			t.Fatal("not enabled after Enable")
		}
	})
	t.Run("no admission policy panics", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		text := panicText(t, func() { clientregistration.Enable(cfg, clientregistration.Options{}) })
		if !strings.Contains(text, "admission") {
			t.Fatalf("panic %q does not name the admission policy", text)
		}
		if cfg.ClientRegistrationEnabled() {
			t.Fatal("enabled without an admission policy")
		}
	})
	t.Run("a default scope that is not allowed panics", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		panicText(t, func() {
			clientregistration.Enable(cfg, clientregistration.Options{
				Admission:     clientregistration.OpenRegistration(),
				AllowedScopes: []string{"api"},
				DefaultScopes: []string{"admin"},
			})
		})
	})
	t.Run("a negative number of redirect URIs panics", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		text := panicText(t, func() {
			clientregistration.Enable(cfg, clientregistration.Options{Admission: clientregistration.OpenRegistration(), MaxRedirectUris: -1})
		})
		if text != "clientregistration.Enable: MaxRedirectUris is negative" || cfg.ClientRegistrationEnabled() {
			t.Fatalf("panic %q", text)
		}
	})
	t.Run("a nil configuration panics", func(t *testing.T) {
		t.Parallel()
		panicText(t, func() { clientregistration.Enable(nil, open) })
	})
	t.Run("after Freeze panics", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		cfg.AllowInMemoryFallback()
		cfg.Freeze()
		panicText(t, func() { clientregistration.Enable(cfg, open) })
	})
	t.Run("a second call panics", func(t *testing.T) {
		t.Parallel()
		cfg := di.NewServerConfig()
		clientregistration.Enable(cfg, open)
		panicText(t, func() { clientregistration.Enable(cfg, open) })
	})
}
