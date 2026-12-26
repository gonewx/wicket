// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"fmt"
	"sync"
	"testing"

	storage_models "github.com/gonewx/wicket/storage/models"
)

func allClients(context.Context, *storage_models.Client) bool { return true }

// allowedOrigin asks the static list the way the CORS policy does.
func allowedOrigin(t *testing.T, cfg *ServerConfig, origin string, accept func(context.Context, *storage_models.Client) bool) bool {
	t.Helper()
	clients, err := staticOriginLookup{cfg.staticClientOrigins(), accept}.FindClientsByAllowedOrigin(context.Background(), origin)
	if err != nil {
		t.Fatal(err)
	}
	return len(clients) > 0
}

func TestStaticClientOriginsAreIndexedOnce(t *testing.T) {
	clients := []*storage_models.Client{seamTestClient("a", true, "", "https://a.example")}
	cfg := &ServerConfig{}
	cfg.SetClients(clients)
	if first, second := cfg.staticClientOrigins(), cfg.staticClientOrigins(); first != second {
		t.Error("the index is built for every request")
	}
	empty := &ServerConfig{}
	if first, second := empty.staticClientOrigins(), empty.staticClientOrigins(); first != second {
		t.Error("the index of no clients is built for every request")
	}
}

func TestStaticClientOriginsStopAtTheFirstAcceptedClient(t *testing.T) {
	var clients []*storage_models.Client
	for i := range 1000 {
		clients = append(clients, seamTestClient(fmt.Sprint("client-", i), true, "", "https://shared.example"))
	}
	cfg := &ServerConfig{}
	cfg.SetClients(clients)
	asked := 0
	count := func(context.Context, *storage_models.Client) bool { asked++; return true }
	if !allowedOrigin(t, cfg, "https://shared.example", count) || asked != 1 {
		t.Errorf("%d clients were looked at", asked)
	}
	asked = 0
	if allowedOrigin(t, cfg, "https://unknown.example", count) || asked != 0 {
		t.Errorf("%d clients were looked at for an unknown origin", asked)
	}
}

// Changing a list or a client in use is not supported, and nothing promises
// what it does. This only makes sure that no origin is allowed by an index that
// no longer fits the clients.
func TestStaticClientOriginsNeverAllowMoreThanTheClients(t *testing.T) {
	const origin = "https://a.example"
	for name, change := range map[string]func([]*storage_models.Client){
		"origin removed":  func(c []*storage_models.Client) { c[1].AllowedCorsOrigins = nil },
		"origin replaced": func(c []*storage_models.Client) { c[1].AllowedCorsOrigins[0] = "https://moved.example" },
		"client replaced": func(c []*storage_models.Client) { c[1] = seamTestClient("a", true, "", "https://moved.example") },
		"client removed":  func(c []*storage_models.Client) { c[1] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			clients := []*storage_models.Client{seamTestClient("other", true, "", ""), seamTestClient("a", true, "", origin)}
			cfg := &ServerConfig{}
			cfg.SetClients(clients)
			if !allowedOrigin(t, cfg, origin, allClients) {
				t.Fatal("refused before the change")
			}
			change(clients)
			if allowedOrigin(t, cfg, origin, allClients) {
				t.Error("allowed after the change")
			}
		})
	}

	// The supported way: another list, with a new object for the changed client.
	current := []*storage_models.Client{seamTestClient("a", true, "", origin)}
	cfg := &ServerConfig{}
	cfg.SetClientsProvider(func() []*storage_models.Client { return current })
	if !allowedOrigin(t, cfg, origin, allClients) {
		t.Fatal("refused before the change")
	}
	current[0].AllowedCorsOrigins = append(current[0].AllowedCorsOrigins, "https://added.example")
	if allowedOrigin(t, cfg, "https://added.example", allClients) {
		t.Error("an origin the index does not know is allowed")
	}
	changed := seamTestClient("a", true, "", origin)
	changed.AllowedCorsOrigins = append(changed.AllowedCorsOrigins, "https://added.example")
	current = []*storage_models.Client{changed}
	if !allowedOrigin(t, cfg, "https://added.example", allClients) {
		t.Error("another list is not followed")
	}
}

func TestStaticClientOriginsWhileTheProviderChangesItsList(t *testing.T) {
	lists := [][]*storage_models.Client{
		{seamTestClient("a", true, "", "https://a.example")},
		{seamTestClient("b", true, "", "https://b.example")},
	}
	var mu sync.Mutex
	current := 0
	cfg := &ServerConfig{}
	cfg.SetClientsProvider(func() []*storage_models.Client {
		mu.Lock()
		defer mu.Unlock()
		return lists[current]
	})
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			for i := range 200 {
				mu.Lock()
				current = (worker + i) % 2
				mu.Unlock()
				origins := cfg.staticClientOrigins()
				for origin, listed := range origins.byOrigin {
					if len(listed) != 1 || origins.clients[listed[0]].AllowedCorsOrigins[0] != origin {
						t.Errorf("%s does not belong to its list", origin)
					}
				}
			}
		})
	}
	group.Wait()
	current = 1
	if allowedOrigin(t, cfg, "https://a.example", allClients) || !allowedOrigin(t, cfg, "https://b.example", allClients) {
		t.Error("the current list does not decide")
	}
}

func TestStaticClientOriginsEndWithTheContext(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.SetClients([]*storage_models.Client{seamTestClient("a", true, "", "https://a.example"), seamTestClient("b", true, "", "https://a.example")})
	ctx, cancel := context.WithCancel(context.Background())
	asked := 0
	_, err := staticOriginLookup{cfg.staticClientOrigins(), func(context.Context, *storage_models.Client) bool { asked++; cancel(); return false }}.
		FindClientsByAllowedOrigin(ctx, "https://a.example")
	if err == nil || asked != 1 {
		t.Errorf("%v after %d clients", err, asked)
	}
}
