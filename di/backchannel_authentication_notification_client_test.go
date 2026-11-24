// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"net/http"
	"testing"
	"time"
)

// Nil makes the notification service use its own client with a bounded timeout.
func TestBackchannelAuthenticationNotificationHttpClientDefaultsToNil(t *testing.T) {
	cfg := &ServerConfig{}
	if client := cfg.BackchannelAuthenticationNotificationHttpClient(); client != nil {
		t.Fatalf("client = %+v, want nil when the host injects none", client)
	}
}

func TestBackchannelAuthenticationNotificationHttpClientKeepsTheHostClient(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Minute} {
		host := &http.Client{Timeout: timeout}
		cfg := &ServerConfig{}
		cfg.SetBackchannelAuthenticationNotificationHttpClient(host)

		if cfg.BackchannelAuthenticationNotificationHttpClient() != host {
			t.Fatalf("timeout %v: expected the host-provided client to be returned as is", timeout)
		}
		if host.Timeout != timeout {
			t.Fatalf("timeout = %v, want %v", host.Timeout, timeout)
		}
	}
}

func TestBackchannelAuthenticationNotificationHttpClientOnNilConfigIsNil(t *testing.T) {
	var cfg *ServerConfig
	if cfg.BackchannelAuthenticationNotificationHttpClient() != nil {
		t.Fatal("expected nil from a nil config")
	}
}
