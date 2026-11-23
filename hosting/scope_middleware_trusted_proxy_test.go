// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/trustedproxy"
)

// optionsProvider is a godi.Provider whose child scopes resolve one
// *config_options.WicketOptions and nothing else.
type optionsProvider struct {
	countingScope
	options *config_options.WicketOptions
}

var wicketOptionsType = reflect.TypeFor[*config_options.WicketOptions]()

func (p *optionsProvider) GetService(t reflect.Type) any {
	if t == wicketOptionsType {
		return p.options
	}
	return nil
}

func (p *optionsProvider) IsService(t reflect.Type) bool { return t == wicketOptionsType }

func (p *optionsProvider) CreateScope() godi.Scope { return p }

// TestScopeMiddlewareStoresTrustedProxyOptions verifies the downstream handler
// sees the TrustedProxy options of the scope's WicketOptions in its request
// context, so SameAsRequest cookies can follow a trusted proxy (DW-456).
func TestScopeMiddlewareStoresTrustedProxyOptions(t *testing.T) {
	t.Parallel()

	options := config_options.NewWicketOptions()
	options.TrustedProxy = &config_options.TrustedProxyOptions{
		Networks: []string{"10.0.0.0/8"},
		Headers:  config_options.TrustedProxyHeaderXForwardedProto,
	}
	root := &optionsProvider{options: options}

	var seen *config_options.TrustedProxyOptions
	handler := ScopeMiddleware(root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = trustedproxy.FromContext(r.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	if seen != options.TrustedProxy {
		t.Fatalf("downstream trusted proxy options = %p, want %p", seen, options.TrustedProxy)
	}
}

// TestScopeMiddlewareWithoutWicketOptions verifies a root that does not
// register the options, or registers a nil one, neither panics nor stores
// trusted proxy options in the request context.
func TestScopeMiddlewareWithoutWicketOptions(t *testing.T) {
	t.Parallel()

	for name, root := range map[string]godi.Provider{
		"not registered": &countingProvider{},
		"nil options":    &optionsProvider{},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			called := false
			var seen *config_options.TrustedProxyOptions
			handler := ScopeMiddleware(root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				seen = trustedproxy.FromContext(r.Context())
			}))
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

			if !called {
				t.Fatal("downstream handler was not called")
			}
			if seen != nil {
				t.Fatalf("downstream trusted proxy options = %v, want nil", seen)
			}
		})
	}
}

// panickingOptionsScope is a request scope whose WicketOptions lookup panics.
type panickingOptionsScope struct {
	countingScope
}

func (s *panickingOptionsScope) GetService(t reflect.Type) any {
	if t == wicketOptionsType {
		panic("options lookup failed")
	}
	return nil
}

// panickingOptionsProvider is a root that resolves a logger and opens
// panickingOptionsScope child scopes.
type panickingOptionsProvider struct {
	countingProvider
	logger *slog.Logger
	scope  *panickingOptionsScope
}

func (p *panickingOptionsProvider) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[*slog.Logger]() {
		return p.logger
	}
	return nil
}

func (p *panickingOptionsProvider) CreateScope() godi.Scope {
	p.scope = &panickingOptionsScope{}
	return p.scope
}

// TestScopeMiddlewareRecoversFromWicketOptionsLookupPanic verifies a panicking
// WicketOptions lookup is logged at Warn level and otherwise ignored: the
// downstream handler runs without trusted proxy options and the scope is
// still closed.
func TestScopeMiddlewareRecoversFromWicketOptionsLookupPanic(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	root := &panickingOptionsProvider{logger: slog.New(slog.NewTextHandler(&logs, nil))}

	called := false
	seen := &config_options.TrustedProxyOptions{}
	handler := ScopeMiddleware(root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		seen = trustedproxy.FromContext(r.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	if !called {
		t.Fatal("downstream handler was not called")
	}
	if seen != nil {
		t.Fatalf("downstream trusted proxy options = %v, want nil", seen)
	}
	if root.scope == nil || !root.scope.closed {
		t.Fatal("request scope was not closed")
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "WicketOptions lookup failed") {
		t.Fatalf("expected a Warn log of the failed lookup, got %q", logs.String())
	}
}
