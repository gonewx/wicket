// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// manyClients is a static list of n clients, the first being first.
func manyClients(first *models.Client, n int) []*models.Client {
	clients := []*models.Client{first}
	for i := 1; i < n; i++ {
		client := models.NewClient()
		client.ClientId = fmt.Sprint("client-", i)
		clients = append(clients, client)
	}
	return clients
}

// A device authorization request without a scope asks for every scope of the
// client and offline access. Working that out must not write into the slice the
// host registered, which concurrent requests share.
func TestDeviceAuthorizationLeavesTheRegisteredScopesAlone(t *testing.T) {
	var client *models.Client
	h := tokenServer(t, func(s *setup) {
		client = s.client
		client.AllowedScopes = append(make([]string, 0, 8), "openid", "api.read")
	})
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			if code, body := post(h, "/connect/deviceauthorization"); code != http.StatusOK {
				t.Errorf("%d %v", code, body)
			}
		})
	}
	group.Wait()
	if spare := client.AllowedScopes[:3][2]; spare != "" {
		t.Errorf("%q was written behind the registered scopes", spare)
	}
}

func BenchmarkStaticClients(b *testing.B) {
	for _, n := range []int{1, 10_000} {
		b.Run(fmt.Sprintf("%d/resolve", n), func(b *testing.B) {
			var s *setup
			tokenServer(b, func(made *setup) { s = made; s.config.SetClients(manyClients(s.client, n)) })
			b.ReportAllocs()
			for b.Loop() {
				if _, err := godi.GetRequired[storage.ClientStore](s.root).FindClientById(b.Context(), "app"); err != nil {
					b.Fatal(err)
				}
			}
		})
		for _, path := range []string{"/.well-known/openid-configuration", "/connect/token", "/elsewhere"} {
			b.Run(fmt.Sprintf("%d%s", n, path), func(b *testing.B) {
				h := tokenServer(b, func(s *setup) { s.config.SetClients(manyClients(s.client, n)) })
				b.ReportAllocs()
				for b.Loop() {
					h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://issuer.example"+path, nil))
				}
			})
		}
	}
}
