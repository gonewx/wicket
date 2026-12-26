// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
)

const jwksPath = "/.well-known/openid-configuration/jwks"

func originClients(count int, origin func(int) string) []*models.Client {
	clients := make([]*models.Client, 0, count)
	for i := range count {
		client := corsClients()[0]
		client.ClientId, client.AllowedCorsOrigins = fmt.Sprint("client-", i), []string{origin(i)}
		clients = append(clients, client)
	}
	return clients
}

func registrations(t *testing.T, clients []*models.Client) *memory.MemoryClientRegistrationStore {
	t.Helper()
	store := memory.NewMemoryClientRegistrationStore()
	for _, client := range clients {
		if _, err := store.RegisterClient(context.Background(), &models.ClientRegistration{Client: client}); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

// The work for a cross-origin request is counted in allocations, which do not
// depend on the speed of the machine.
func TestCorsWorkDoesNotGrowWithTheClients(t *testing.T) {
	for source, use := range map[string]func(*di.ServerConfig, []*models.Client){
		"registered": func(c *di.ServerConfig, clients []*models.Client) {
			c.SetClientRegistrationStore(registrations(t, clients))
		},
		"static": func(c *di.ServerConfig, clients []*models.Client) { c.SetClients(clients) },
	} {
		for name, origin := range map[string]func(int) string{
			"own origins":   func(i int) string { return fmt.Sprintf("https://%d.example", i) },
			"shared origin": func(int) string { return "https://0.example" },
		} {
			t.Run(source+" "+name, func(t *testing.T) {
				work := func(count int, from string) float64 {
					h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
						use(c, originClients(count, origin))
						c.EnableCors()
					}, nil)
					if allowed := preflight(h, jwksPath, from, "GET").Header().Get("Access-Control-Allow-Origin") != ""; allowed != (from == "https://0.example") {
						t.Errorf("%s: allowed %v", from, allowed)
					}
					return testing.AllocsPerRun(50, func() { preflight(h, jwksPath, from, "GET") })
				}
				for _, from := range []string{"https://0.example", "https://unknown.example"} {
					if few, many := work(10, from), work(1000, from); many > few+20 {
						t.Errorf("%s: %v allocations with 10 clients, %v with 1000", from, few, many)
					}
				}
			})
		}
	}
}

// filteringStore is a registration store of a host with a lookup of its own.
type filteringStore struct {
	*memory.MemoryClientRegistrationStore
	asked atomic.Int32
}

func (s *filteringStore) FindClientsByAllowedOrigin(context.Context, string) ([]*models.Client, error) {
	s.asked.Add(1)
	return nil, nil
}

func TestCorsUsesTheLookupOfTheHost(t *testing.T) {
	store := &filteringStore{MemoryClientRegistrationStore: registrations(t, corsClients())}
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
		c.SetClientRegistrationStore(store)
		c.EnableCors()
	}, nil)
	if w := preflight(h, "/connect/token", appOrigin, "POST"); len(corsHeaders(w.Header())) != 0 || store.asked.Load() != 1 {
		t.Errorf("asked %d times: %v", store.asked.Load(), w.Header())
	}
}

// looseStore matches origins without regard to case, as many databases do.
type looseStore struct{ *memory.MemoryClientStore }

func (s looseStore) FindClientsByAllowedOrigin(ctx context.Context, origin string) ([]*models.Client, error) {
	found, _ := s.MemoryClientStore.FindClientsByAllowedOrigin(ctx, "https://APP.example")
	exact, _ := s.MemoryClientStore.FindClientsByAllowedOrigin(ctx, origin)
	return append(append([]*models.Client{nil}, found...), exact...), nil
}

func TestCorsComparesTheOriginAgain(t *testing.T) {
	clients := corsClients()
	clients[0].AllowedCorsOrigins = []string{"https://APP.example"}
	memoryStore, _ := memory.NewMemoryClientStore(clients)
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
		c.SetClientStore(looseStore{memoryStore})
		c.EnableCors()
	}, nil)
	if w := preflight(h, "/connect/token", appOrigin, "POST"); len(corsHeaders(w.Header())) != 0 {
		t.Errorf("a loose match is allowed: %v", w.Header())
	}
	if w := preflight(h, "/connect/token", "capacitor://localhost", "POST"); w.Header().Get("Access-Control-Allow-Origin") != "capacitor://localhost" {
		t.Errorf("an exact match is refused: %v", w.Header())
	}
}

func TestCorsFollowsTheRegistration(t *testing.T) {
	store := registrations(t, corsClients())
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
		c.SetClientRegistrationStore(store)
		c.EnableCors()
	}, nil)
	allowed := func(origin string) bool {
		return preflight(h, "/connect/token", origin, "POST").Header().Get("Access-Control-Allow-Origin") == origin
	}
	update := func(revision int, change func(*models.Client)) {
		t.Helper()
		registration, err := store.FindClientRegistration(context.Background(), "app")
		if err != nil {
			t.Fatal(err)
		}
		change(registration.Client)
		if _, err := store.UpdateClientRegistration(context.Background(), registration, revision); err != nil {
			t.Fatal(err)
		}
	}
	if !allowed(appOrigin) {
		t.Error("a registered origin is refused")
	}
	update(1, func(c *models.Client) { c.AllowedCorsOrigins = []string{"https://moved.example"} })
	if allowed(appOrigin) || !allowed("https://moved.example") {
		t.Error("an update is not followed")
	}
	update(2, func(c *models.Client) { c.Enabled = false })
	if allowed("https://moved.example") {
		t.Error("a disabled client counts")
	}
	update(3, func(c *models.Client) { c.Enabled = true })
	if err := store.RemoveClientRegistration(context.Background(), "app", 4); err != nil {
		t.Fatal(err)
	}
	if allowed("https://moved.example") {
		t.Error("a removed client counts")
	}
}

func TestCorsFollowsTheClientsProvider(t *testing.T) {
	var clients atomic.Pointer[[]*models.Client]
	first := corsClients()
	clients.Store(&first)
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
		c.SetClientsProvider(func() []*models.Client { return *clients.Load() })
		c.EnableCors()
	}, nil)
	if w := preflight(h, "/connect/token", appOrigin, "POST"); len(corsHeaders(w.Header())) == 0 {
		t.Error("refused")
	}
	second := corsClients()[2:]
	clients.Store(&second)
	if w := preflight(h, "/connect/token", appOrigin, "POST"); len(corsHeaders(w.Header())) != 0 {
		t.Error("the list of the provider is not read again")
	}
}

func TestCorsVaryAndCaching(t *testing.T) {
	compression := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Vary", "Accept-Encoding")
			next.ServeHTTP(w, r)
		})
	}
	interval := 60
	h := corsServer(t, func(c *di.ServerConfig, o *config_options.WicketOptions) {
		c.SetClients(corsClients())
		c.EnableCors()
		o.IssuerUri = "https://issuer.example/tenant"
		o.Discovery.ResponseCacheInterval = &interval
		o.Cors.PreflightCacheDuration = new(time.Duration)
	}, compression)
	w := send(h, "GET", "/.well-known/openid-configuration", "Origin", appOrigin)
	vary := strings.Join(w.Header().Values("Vary"), ", ")
	if w.Code != 200 || !strings.Contains(vary, "Accept-Encoding") || strings.Count(vary, "Origin") != 1 || !strings.Contains(w.Header().Get("Cache-Control"), "max-age") {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	w = preflight(h, "/.well-known/oauth-authorization-server/tenant", appOrigin, "GET")
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != appOrigin || !slices.Equal(w.Header().Values("Access-Control-Max-Age"), []string{"0"}) {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}
