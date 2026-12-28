// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
)

func askMetadata(h http.Handler) {
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://issuer.example"+path, nil))
	}
}

// aboutDiscovery keeps the warnings and errors about the document.
func aboutDiscovery(records []recordedEntry) []recordedEntry {
	return slices.DeleteFunc(atLeast(records, slog.LevelWarn), func(e recordedEntry) bool {
		return !strings.Contains(strings.ToLower(e.message), "discovery")
	})
}

// Anybody may ask for the metadata, so what is wrong with it is logged once.
func TestDiscoveryWarningsAreLoggedOnce(t *testing.T) {
	entries := map[string]any{}
	keys := []string{
		wicket.DiscoveryTokenEndpointAuthSigningAlgorithmsSupported, wicket.DiscoveryDPoPSigningAlgValuesSupported,
		wicket.DiscoveryIntrospectionSigningAlgValuesSupported, wicket.DiscoveryPromptValuesSupported,
		"revocation_endpoint_auth_methods_supported", "revocation_endpoint_auth_signing_alg_values_supported",
		// The server writes these itself, which is an error.
		wicket.DiscoveryIssuer, wicket.DiscoveryScopesSupported,
	}
	for _, key := range keys[1:] {
		entries[key] = []string{"x"}
	}
	logs := []*recordedLog{{}, {}}
	var servers []http.Handler
	for _, log := range logs {
		servers = append(servers, tokenServer(t, func(s *setup) {
			s.config.SetLogger(slog.New(log))
			s.options.MutualTls.Enabled = true
			s.options.Discovery.CustomEntries = entries
		}))
	}

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { askMetadata(servers[0]) })
	}
	wg.Wait()
	first := aboutDiscovery(logs[0].take())
	if len(first) != len(keys) {
		t.Errorf("%d warnings, want one for mutual TLS and one for each of %d entries: %v", len(first), len(keys)-1, first)
	}

	// Something else that is wrong is logged as well.
	entries[keys[0]] = []string{"x"}
	askMetadata(servers[0])
	askMetadata(servers[0])
	if more := aboutDiscovery(logs[0].take()); len(more) != 1 || !strings.Contains(more[0].message, keys[0]) {
		t.Errorf("after another entry: %v", more)
	}

	// Another server in the process has its own log.
	askMetadata(servers[1])
	if other := aboutDiscovery(logs[1].take()); len(other) != len(keys)+1 {
		t.Errorf("the second server: %d warnings, want %d: %v", len(other), len(keys)+1, other)
	}
}

// A logger that does not take warnings has not been told.
func TestDiscoveryWarningsReachALaterLogger(t *testing.T) {
	var s *setup
	h := tokenServer(t, func(given *setup) {
		s = given
		s.config.SetLogger(slog.New(slog.DiscardHandler))
		s.options.MutualTls.Enabled = true
	})
	askMetadata(h)
	log := &recordedLog{}
	s.config.SetLogger(slog.New(log))
	askMetadata(h)
	if records := aboutDiscovery(log.take()); len(records) != 1 {
		t.Errorf("%v", records)
	}
}

func TestDiscoveryWarningsKeepTheAttributes(t *testing.T) {
	log := &recordedLog{}
	h := tokenServer(t, func(s *setup) {
		s.config.SetLogger(slog.New(log))
		s.options.MutualTls.Enabled = true
	})
	askMetadata(h)
	if records := aboutDiscovery(log.take()); len(records) != 1 || fmt.Sprint(records[0].attrs) != "map[tls_client_authentication_registered:false]" {
		t.Errorf("%v", records)
	}
}

type unreachableKeys struct{}

func (unreachableKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return nil, errors.New("the key store cannot be reached")
}

// A failure at run time is not about the configuration: it is logged at every
// request, whether the document can still be made or not.
func TestDiscoveryFailuresAreLoggedEveryTime(t *testing.T) {
	for name, tc := range map[string]struct {
		keyManagement bool
		messages      []string
	}{
		"with other keys":    {true, []string{"validation key store read failed"}},
		"without other keys": {false, []string{"validation key store read failed", "hosting: endpoint handler failed"}},
	} {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			h := tokenServer(t, func(s *setup) {
				s.options.KeyManagement.Enabled = tc.keyManagement
				s.config.SetLogger(slog.New(log))
				s.config.SetValidationKeysStores([]storage.ValidationKeysStore{unreachableKeys{}})
			})
			count := func() map[string]int {
				log.take()
				askMetadata(h)
				counts := map[string]int{}
				for _, record := range atLeast(log.take(), slog.LevelWarn) {
					counts[record.message]++
				}
				return counts
			}
			first := count()
			for _, message := range tc.messages {
				if first[message] == 0 {
					t.Errorf("%q is not logged: %v", message, first)
				}
			}
			for range 3 {
				again := count()
				for _, message := range tc.messages {
					if again[message] != first[message] {
						t.Errorf("%q: %d records, then %d", message, first[message], again[message])
					}
				}
			}
		})
	}
}
