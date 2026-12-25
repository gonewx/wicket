// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/netguard"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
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

// While outbound filtering is in force the default client refuses non-public
// addresses, and a client of the host is used with its own transport.
func TestNotificationClientUsesOutboundFiltering(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		filtered, injected bool
		refused            bool
	}{
		"filtering off":                      {},
		"filtering on":                       {filtered: true, refused: true},
		"filtering on with a client of host": {filtered: true, injected: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var received atomic.Int32
			endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				received.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(endpoint.Close)
			root, config := newAssertionRoot(t)
			if tc.filtered {
				config.EnableClientRegistration((&recordingFactory{}).build)
				config.RefuseClientRegistrationPrivateNetworkUris()
			}
			if tc.injected {
				config.SetBackchannelAuthenticationNotificationHttpClient(&http.Client{Transport: endpoint.Client().Transport})
			}
			if !tc.injected {
				client := config.BackchannelAuthenticationNotificationHttpClient()
				if (client != nil) != tc.filtered {
					t.Fatalf("client = %+v with filtering %t", client, tc.filtered)
				}
				if client != nil {
					if client.Timeout != 5*time.Second {
						t.Errorf("timeout = %v, want 5s", client.Timeout)
					}
					if err := client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
						t.Errorf("CheckRedirect error = %v, want %v", err, http.ErrUseLastResponse)
					}
				}
			}

			err := godi.GetRequired[services.BackchannelAuthenticationNotificationService](root).Notify(t.Context(), &storage_models.BackchannelAuthenticationRequest{
				RequestId:                  "auth-request-id",
				DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
				ClientNotificationToken:    "notification-token",
				ClientNotificationEndpoint: endpoint.URL,
			})

			if got := errors.Is(err, netguard.ErrRefusedAddress); got != tc.refused {
				t.Fatalf("error = %v, refused = %t, want %t", err, got, tc.refused)
			}
			if tc.injected && (err != nil || received.Load() != 1) {
				t.Fatalf("error = %v, received = %d; want one notification", err, received.Load())
			}
			// Without filtering the default client reaches the address and
			// only fails to trust the certificate of the test server.
			if !tc.filtered && (err == nil || !strings.Contains(err.Error(), "certificate")) {
				t.Fatalf("error = %v, want a certificate error", err)
			}
		})
	}
}
