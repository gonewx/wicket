// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestJwtRequestUriClientWithoutPolicyIsLogged(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		enabled, client, policy bool
		warns                   bool
	}{
		{"nothing set", true, false, false, false},
		{"switched off", false, true, false, false},
		{"client alone", true, true, false, true},
		{"client and policy", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, cfg := newAssertionRoot(t)
			var logs bytes.Buffer
			cfg.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
			godi.GetRequired[*config_options.WicketOptions](root).Endpoints.EnableJwtRequestUri = tc.enabled
			if tc.client {
				cfg.SetJwtRequestUriHttpClient(http.DefaultClient)
			}
			if tc.policy {
				cfg.SetJwtRequestUriPolicy(func(context.Context, *storage_models.Client, string) bool { return false })
			}
			cfg.Freeze()
			if got := strings.Contains(logs.String(), "SetJwtRequestUriPolicy"); got != tc.warns {
				t.Fatalf("warned %v, want %v: %s", got, tc.warns, logs.String())
			}
		})
	}
}

// TestJwtRequestUriServiceOfTheContainerIsRestricted covers every way to take
// the service from the container; none may reach an internal address.
func TestJwtRequestUriServiceOfTheContainerIsRestricted(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.Freeze()
	fetchers := append(godi.GetServices[services.JwtRequestUriHttpClient](root),
		root.NewJwtRequestUriHttpClient(), godi.GetRequired[services.JwtRequestUriHttpClient](root))
	for _, fetcher := range fetchers {
		if _, err := fetcher.GetJwt("https://127.0.0.1:1/request.jwt", nil); err == nil || !strings.HasPrefix(err.Error(), "refused_address ") {
			t.Errorf("err = %v", err)
		}
	}
}

// TestJwtRequestUriClientIsCopiedWhenItIsSet: what the host does with its
// client afterwards has no effect, and http.DefaultClient is not taken for the
// default of the constructor.
func TestJwtRequestUriClientIsCopiedWhenItIsSet(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	transport := &http.Transport{}
	client := &http.Client{Transport: transport}
	cfg.SetJwtRequestUriHttpClient(client)
	client.Transport = nil
	if got := cfg.jwtRequestUriHttpClient; got == client || got.Transport != transport {
		t.Errorf("the client changed after it was set: %+v", got)
	}
	cfg.SetJwtRequestUriHttpClient(http.DefaultClient)
	if cfg.jwtRequestUriHttpClient == http.DefaultClient {
		t.Error("http.DefaultClient was not copied")
	}
	cfg.SetJwtRequestUriHttpClient(nil)
	if cfg.jwtRequestUriHttpClient != nil {
		t.Error("nil does not bring the default back")
	}
}
