// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
)

// stubRegistrationHandler answers every request with 299 and records the
// services it was built from.
type stubRegistrationHandler struct{}

func (stubRegistrationHandler) Process(w http.ResponseWriter, _ *http.Request) error {
	w.WriteHeader(299)
	return nil
}

// recordingFactory is a client registration handler factory that records
// the services of every build.
type recordingFactory struct {
	mu     sync.Mutex
	builds []ClientRegistrationServices
	err    error
}

func (f *recordingFactory) build(services ClientRegistrationServices) (hosting.EndpointHandler, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.builds = append(f.builds, services)
	if f.err != nil {
		return nil, f.err
	}
	return stubRegistrationHandler{}, nil
}

func (f *recordingFactory) last(t *testing.T) ClientRegistrationServices {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.builds) == 0 {
		t.Fatal("the factory was never called")
	}
	return f.builds[len(f.builds)-1]
}

// registrationRouteStatus sends method to the client registration route of
// root through the wicket middleware, with a fall-through handler that
// answers 404, and returns the status code.
func registrationRouteStatus(t *testing.T, root *Root, method string) int {
	t.Helper()
	router := godi.GetRequired[hosting.EndpointRouter](root)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := hosting.ScopeMiddleware(root)(hosting.NewMiddleware(logger, router).Use(http.NotFoundHandler()))
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	request, err := http.NewRequest(method, server.URL+"/"+wicket.ProtocolRoutePathsClientRegistration, strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return response.StatusCode
}

func registrationEndpoint(t *testing.T, root *Root) *hosting.Endpoint {
	t.Helper()
	for _, endpoint := range godi.GetServices[*hosting.Endpoint](root) {
		if endpoint.Path == "/"+wicket.ProtocolRoutePathsClientRegistration {
			if endpoint.Name != wicket.EndpointNamesClientRegistration {
				t.Fatalf("route %s is named %q", endpoint.Path, endpoint.Name)
			}
			return endpoint
		}
	}
	t.Fatalf("route %s is not registered", wicket.ProtocolRoutePathsClientRegistration)
	return nil
}

func TestEnableClientRegistration(t *testing.T) {
	t.Parallel()

	t.Run("disabled by default", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		if cfg.ClientRegistrationEnabled() || cfg.clientRegistrationStoreRequired() {
			t.Fatal("enabled without a declaration")
		}
		var absent *ServerConfig
		if absent.ClientRegistrationEnabled() {
			t.Fatal("a nil configuration reports the feature enabled")
		}
	})
	t.Run("enables and records the dependent feature", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.EnableClientRegistration((&recordingFactory{}).build)
		if !cfg.ClientRegistrationEnabled() {
			t.Fatal("not enabled")
		}
		if !cfg.clientRegistrationDependentFeatureEnabled(clientRegistrationFeatureName) || !cfg.clientRegistrationStoreRequired() {
			t.Fatal("the client registration store seam did not become required")
		}
	})
	t.Run("after Freeze panics", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.AllowInMemoryFallback()
		cfg.Freeze()
		text := panicText(t, func() { cfg.EnableClientRegistration((&recordingFactory{}).build) })
		if !strings.Contains(text, "after Freeze") {
			t.Fatalf("panic %q does not name Freeze", text)
		}
		if cfg.ClientRegistrationEnabled() {
			t.Fatal("enabled after Freeze")
		}
	})
	t.Run("nil factory panics", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		panicText(t, func() { cfg.EnableClientRegistration(nil) })
		if cfg.ClientRegistrationEnabled() || cfg.clientRegistrationStoreRequired() {
			t.Fatal("a nil factory enabled the feature")
		}
	})
	t.Run("second call panics", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.EnableClientRegistration((&recordingFactory{}).build)
		text := panicText(t, func() { cfg.EnableClientRegistration((&recordingFactory{}).build) })
		if !strings.Contains(text, "twice") {
			t.Fatalf("panic %q does not name the repeated call", text)
		}
	})
	t.Run("Freeze requires the store seam", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.AllowInMemoryFallback()
		cfg.EnableClientRegistration((&recordingFactory{}).build)
		text := panicText(t, cfg.Freeze)
		if !strings.Contains(text, clientRegistrationStoreSeamName) {
			t.Fatalf("panic %q does not name the client registration store seam", text)
		}
	})
}

func TestClientRegistrationRoute(t *testing.T) {
	t.Parallel()

	t.Run("not enabled: the route yields no handler and answers 404", func(t *testing.T) {
		t.Parallel()
		root := newClientSeamRoot(t)
		cfg := root.ServerConfig()
		cfg.AllowInMemoryFallback()
		cfg.Freeze()

		scope := root.CreateScope()
		t.Cleanup(func() { _ = scope.Close() })
		handler, err := registrationEndpoint(t, root).Handler(scope)
		if err != nil || handler != nil {
			t.Fatalf("Handler() = %v, %v; want no handler", handler, err)
		}
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			if status := registrationRouteStatus(t, root, method); status != http.StatusNotFound {
				t.Fatalf("%s status = %d, want 404", method, status)
			}
		}
	})

	t.Run("enabled: the route serves the handler of the factory", func(t *testing.T) {
		t.Parallel()
		root := newClientSeamRoot(t)
		cfg := root.ServerConfig()
		store := storage_memory.NewMemoryClientRegistrationStore()
		cfg.SetClientRegistrationStore(store)
		cfg.AllowInMemoryFallback()
		factory := &recordingFactory{}
		cfg.EnableClientRegistration(factory.build)
		cfg.Freeze()
		// The host rewrites the singleton options of the container.
		hostPrefixes := []string{"com.example.", "javascript:"}
		godi.GetRequired[*config_options.WicketOptions](root).Validation.InvalidRedirectUriPrefixes = hostPrefixes

		if status := registrationRouteStatus(t, root, http.MethodPost); status != 299 {
			t.Fatalf("status = %d, want the stub handler's 299", status)
		}
		services := factory.last(t)
		if services.Store != storage.ClientRegistrationStore(store) {
			t.Fatalf("Store = %v, want the injected store", services.Store)
		}
		if services.Validator == nil || services.Clock == nil || services.Logger == nil {
			t.Fatalf("services incomplete: %+v", services)
		}
		if services.HighSecurityProfileEnabled {
			t.Fatal("HighSecurityProfileEnabled set without the profile")
		}
		if services.Validation == nil || !slices.Equal(services.Validation.InvalidRedirectUriPrefixes, hostPrefixes) {
			t.Fatalf("Validation = %+v, want the host's prefixes %v", services.Validation, hostPrefixes)
		}
		if !strings.HasPrefix(services.BaseUrl, "http://127.0.0.1:") || strings.HasSuffix(services.BaseUrl, "/") {
			t.Fatalf("BaseUrl = %q, want the request base URL without a trailing slash", services.BaseUrl)
		}
	})

	t.Run("enabled: a factory failure answers 500", func(t *testing.T) {
		t.Parallel()
		root := newClientSeamRoot(t)
		cfg := root.ServerConfig()
		cfg.SetClientRegistrationStore(storage_memory.NewMemoryClientRegistrationStore())
		cfg.AllowInMemoryFallback()
		cfg.EnableClientRegistration((&recordingFactory{err: errors.New("broken")}).build)
		cfg.Freeze()

		if status := registrationRouteStatus(t, root, http.MethodPost); status != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", status)
		}
	})

	t.Run("enabled without a store on an unfrozen configuration: 500, never silent", func(t *testing.T) {
		t.Parallel()
		root := newClientSeamRoot(t)
		factory := &recordingFactory{}
		root.ServerConfig().EnableClientRegistration(factory.build)

		scope := root.CreateScope()
		t.Cleanup(func() { _ = scope.Close() })
		if _, err := registrationEndpoint(t, root).Handler(scope); err == nil {
			t.Fatal("the route built a handler without the store")
		}
		if status := registrationRouteStatus(t, root, http.MethodPost); status != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", status)
		}
		if len(factory.builds) != 0 {
			t.Fatal("the factory was called without the store")
		}
	})
}
