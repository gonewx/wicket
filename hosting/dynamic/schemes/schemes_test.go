// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package schemes

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dynamicscheme"
)

// fakeInner is a controllable static-registry stand-in exposing the eleven
// auth.SchemeProvider methods.
type fakeInner struct {
	all         []*auth.Scheme
	byName      map[string]*auth.Scheme
	defaultAuth *auth.Scheme
	added       []*auth.Scheme
	removed     []string
}

func newFakeInner(schemes ...*auth.Scheme) *fakeInner {
	byName := map[string]*auth.Scheme{}
	for _, s := range schemes {
		byName[s.Name] = s
	}
	var def *auth.Scheme
	if len(schemes) > 0 {
		def = schemes[0]
	}
	return &fakeInner{all: schemes, byName: byName, defaultAuth: def}
}

func (f *fakeInner) GetAllSchemes() []*auth.Scheme              { return f.all }
func (f *fakeInner) GetScheme(name string) *auth.Scheme         { return f.byName[name] }
func (f *fakeInner) GetDefaultAuthenticateScheme() *auth.Scheme { return f.defaultAuth }
func (f *fakeInner) GetDefaultChallengeScheme() *auth.Scheme    { return f.defaultAuth }
func (f *fakeInner) GetDefaultForbidScheme() *auth.Scheme       { return f.defaultAuth }
func (f *fakeInner) GetDefaultSignInScheme() *auth.Scheme       { return f.defaultAuth }
func (f *fakeInner) GetDefaultSignOutScheme() *auth.Scheme      { return f.defaultAuth }
func (f *fakeInner) AddScheme(s *auth.Scheme) error             { f.added = append(f.added, s); return nil }
func (f *fakeInner) TryAddScheme(s *auth.Scheme) bool           { f.added = append(f.added, s); return true }
func (f *fakeInner) RemoveScheme(name string) bool {
	f.removed = append(f.removed, name)
	_, ok := f.byName[name]
	return ok
}
func (f *fakeInner) GetRequestHandlerSchemes() ([]*auth.Scheme, error) {
	var schemes []*auth.Scheme
	for _, s := range f.all {
		if s != nil && s.HandlesRequests {
			schemes = append(schemes, s)
		}
	}
	return schemes, nil
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

// errStore returns an error from AllProviders/GetProvider to exercise the
// degrade-to-static path.
type errStore struct{}

func (errStore) GetProvider(string) (*dynamicscheme.Provider, error) {
	return nil, errors.New("boom")
}
func (errStore) AllProviders() ([]*dynamicscheme.Provider, error) { return nil, errors.New("boom") }
func (errStore) PutProvider(*dynamicscheme.Provider) error        { return nil }
func (errStore) DeleteProvider(string) error                      { return nil }

func enabledResolver(t *testing.T, providers ...*dynamicscheme.Provider) *dynamicscheme.Resolver {
	t.Helper()
	store := dynamicscheme.NewMemoryStore()
	for _, p := range providers {
		if err := store.PutProvider(p); err != nil {
			t.Fatalf("seed store: %v", err)
		}
	}
	return dynamicscheme.NewResolver(store, fixedClock{time.Unix(1_700_000_000, 0)}, true, time.Minute)
}

func decorate(inner auth.SchemeProvider) *wicket.Decorator[auth.SchemeProvider] {
	return wicket.NewDecorator[auth.SchemeProvider](inner)
}

func dynProvider(scheme string, enabled bool) *dynamicscheme.Provider {
	return &dynamicscheme.Provider{Scheme: scheme, Enabled: enabled, Protocol: "oidc"}
}

func TestAuthSchemeProviderDisabledPassThrough(t *testing.T) {
	t.Parallel()

	inner := newFakeInner(auth.NewScheme("static", "cookie"))
	// Enabled=false: resolver present but disabled — must not merge dynamic rows.
	disabled := dynamicscheme.NewResolver(dynamicscheme.NewMemoryStore(), fixedClock{}, false, time.Minute)
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: false}, disabled, nil)

	if got := p.GetScheme("static"); got == nil || got.Name != "static" {
		t.Fatalf("GetScheme(static) = %v, want static", got)
	}
	if got := p.GetScheme("dynamic"); got != nil {
		t.Fatal("disabled provider must not resolve dynamic schemes")
	}
	if all := p.GetAllSchemes(); len(all) != 1 || all[0].Name != "static" {
		t.Fatalf("GetAllSchemes = %v, want [static]", all)
	}
	if got := p.GetDefaultAuthenticateScheme(); got == nil || got.Name != "static" {
		t.Fatal("default authenticate scheme should delegate to inner")
	}
}

func TestAuthSchemeProviderNilInner(t *testing.T) {
	t.Parallel()

	p := NewAuthSchemeProvider(nil, &config_options.DynamicProviderOptions{Enabled: true}, enabledResolver(t), nil)
	if p.GetAllSchemes() != nil {
		t.Fatal("nil inner GetAllSchemes should be nil")
	}
	if p.GetScheme("x") != nil {
		t.Fatal("nil inner GetScheme should be nil")
	}
	if p.GetDefaultAuthenticateScheme() != nil {
		t.Fatal("nil inner default should be nil")
	}
	if p.AddScheme(auth.NewScheme("x", "y")) != nil {
		t.Fatal("nil inner AddScheme should be nil error")
	}
	if p.TryAddScheme(auth.NewScheme("x", "y")) {
		t.Fatal("nil inner TryAddScheme should be false")
	}
	if s, err := p.GetRequestHandlerSchemes(); s != nil || err != nil {
		t.Fatalf("nil inner GetRequestHandlerSchemes = %v,%v", s, err)
	}
}

func TestAuthSchemeProviderEnabledResolution(t *testing.T) {
	t.Parallel()

	inner := newFakeInner(auth.NewScheme("static", "cookie"))
	resolver := enabledResolver(t, dynProvider("dynamic", true), dynProvider("off", false))
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	tests := map[string]struct {
		name string
		want string // "" means nil expected
	}{
		"static hit":            {"static", "static"},
		"dynamic hit on miss":   {"dynamic", "dynamic"},
		"disabled row not seen": {"off", ""},
		"absent":                {"absent", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := p.GetScheme(tt.name)
			if tt.want == "" {
				if got != nil {
					t.Fatalf("GetScheme(%s) = %v, want nil", tt.name, got)
				}
				return
			}
			if got == nil || got.Name != tt.want {
				t.Fatalf("GetScheme(%s) = %v, want %s", tt.name, got, tt.want)
			}
		})
	}
}

func TestAuthSchemeProviderMergeAndConflict(t *testing.T) {
	t.Parallel()

	inner := newFakeInner(auth.NewScheme("static", "cookie"), auth.NewScheme("shared", "cookie"))
	// "shared" also exists dynamically: static must win and not be duplicated.
	resolver := enabledResolver(t, dynProvider("shared", true), dynProvider("adyn", true), dynProvider("zdyn", true))
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	all := p.GetAllSchemes()
	// static first (static, shared), then dynamic in scheme order (adyn, zdyn);
	// shared not duplicated.
	wantOrder := []string{"static", "shared", "adyn", "zdyn"}
	if len(all) != len(wantOrder) {
		t.Fatalf("GetAllSchemes len = %d (%v), want %d", len(all), names(all), len(wantOrder))
	}
	for i, w := range wantOrder {
		if all[i].Name != w {
			t.Fatalf("GetAllSchemes[%d] = %s, want %s (full %v)", i, all[i].Name, w, names(all))
		}
	}
}

func TestAuthSchemeProviderDefaultsIgnoreDynamic(t *testing.T) {
	t.Parallel()

	inner := newFakeInner(auth.NewScheme("static", "cookie"))
	resolver := enabledResolver(t, dynProvider("dynamic", true))
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	for name, got := range map[string]*auth.Scheme{
		"authenticate": p.GetDefaultAuthenticateScheme(),
		"challenge":    p.GetDefaultChallengeScheme(),
		"forbid":       p.GetDefaultForbidScheme(),
		"signin":       p.GetDefaultSignInScheme(),
		"signout":      p.GetDefaultSignOutScheme(),
	} {
		if got == nil || got.Name != "static" {
			t.Fatalf("default %s = %v, want static (dynamic rows must not affect defaults)", name, got)
		}
	}
}

func TestAuthSchemeProviderAddDelegates(t *testing.T) {
	t.Parallel()

	inner := newFakeInner()
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, enabledResolver(t), nil)
	_ = p.AddScheme(auth.NewScheme("a", "cookie"))
	if !p.TryAddScheme(auth.NewScheme("b", "cookie")) {
		t.Fatal("TryAddScheme should delegate to inner and return true")
	}
	if len(inner.added) != 2 {
		t.Fatalf("inner.added = %d, want 2 (AddScheme/TryAddScheme delegate to static registry)", len(inner.added))
	}
}

func TestAuthSchemeProviderResolverErrorDegrades(t *testing.T) {
	t.Parallel()

	inner := newFakeInner(auth.NewScheme("static", "cookie"))
	resolver := dynamicscheme.NewResolver(errStore{}, fixedClock{}, true, time.Minute)
	p := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	// Resolver error must degrade to the static view, not panic or fail.
	if got := p.GetScheme("static"); got == nil {
		t.Fatal("static scheme should still resolve when the resolver errors")
	}
	if got := p.GetScheme("dynamic"); got != nil {
		t.Fatal("dynamic lookup on resolver error should return nil (degrade)")
	}
	if all := p.GetAllSchemes(); len(all) != 1 || all[0].Name != "static" {
		t.Fatalf("GetAllSchemes on resolver error = %v, want [static]", names(all))
	}
}

func TestUseSchemeAuthMiddleware(t *testing.T) {
	t.Parallel()

	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})

	tests := map[string]struct {
		options  *config_options.DynamicProviderOptions
		sameHTTP bool // disabled returns next unchanged
	}{
		"disabled returns next": {&config_options.DynamicProviderOptions{Enabled: false}, true},
		"nil options no-op":     {nil, true},
		"enabled wraps":         {&config_options.DynamicProviderOptions{Enabled: true}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mw := UseSchemeAuthMiddleware(nil, tt.options)
			wrapped := mw(terminal)
			// Behavior: the request still reaches the terminal handler in both states.
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://wicket.test/", nil))
			if rec.Code != http.StatusTeapot {
				t.Fatalf("wrapped handler did not pass through: code %d", rec.Code)
			}
		})
	}
}

func names(schemes []*auth.Scheme) []string {
	out := make([]string, 0, len(schemes))
	for _, s := range schemes {
		out = append(out, s.Name)
	}
	return out
}

func requestHandlerScheme(name string) *auth.Scheme {
	scheme := auth.NewScheme(name, "oidc")
	scheme.HandlesRequests = true
	return scheme
}

func TestAuthSchemeProviderRequestHandlerSchemesSymmetry(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		enabled   bool
		inner     *fakeInner
		resolver  func(t *testing.T) *dynamicscheme.Resolver
		wantNames []string
	}{
		"disabled is pure pass-through of the static view": {
			enabled: false,
			inner:   newFakeInner(requestHandlerScheme("static"), auth.NewScheme("plain", "cookie")),
			resolver: func(t *testing.T) *dynamicscheme.Resolver {
				return dynamicscheme.NewResolver(dynamicscheme.NewMemoryStore(), fixedClock{}, false, time.Minute)
			},
			wantNames: []string{"static"},
		},
		"enabled merges dynamic providers behind the static view": {
			enabled: true,
			inner:   newFakeInner(requestHandlerScheme("static"), auth.NewScheme("plain", "cookie")),
			resolver: func(t *testing.T) *dynamicscheme.Resolver {
				return enabledResolver(t, dynProvider("dynamic", true), dynProvider("off", false))
			},
			wantNames: []string{"static", "dynamic"},
		},
		"static name shadows the dynamic row": {
			enabled: true,
			inner:   newFakeInner(requestHandlerScheme("shared")),
			resolver: func(t *testing.T) *dynamicscheme.Resolver {
				return enabledResolver(t, dynProvider("shared", true), dynProvider("extra", true))
			},
			wantNames: []string{"shared", "extra"},
		},
		"static non-handler name shadows the dynamic row": {
			enabled: true,
			inner:   newFakeInner(auth.NewScheme("cookie", "cookie"), requestHandlerScheme("static")),
			resolver: func(t *testing.T) *dynamicscheme.Resolver {
				return enabledResolver(t, dynProvider("cookie", true), dynProvider("dyn", true))
			},
			wantNames: []string{"static", "dyn"},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider := NewAuthSchemeProvider(decorate(tc.inner), &config_options.DynamicProviderOptions{Enabled: tc.enabled}, tc.resolver(t), nil)

			schemes, err := provider.GetRequestHandlerSchemes()
			if err != nil {
				t.Fatalf("GetRequestHandlerSchemes error: %v", err)
			}
			got := map[string]bool{}
			for _, scheme := range schemes {
				if !scheme.HandlesRequests {
					t.Fatalf("scheme %s lost its request-handling capability", scheme.Name)
				}
				got[scheme.Name] = true
			}
			if len(got) != len(tc.wantNames) {
				t.Fatalf("GetRequestHandlerSchemes = %v, want %v", names(schemes), tc.wantNames)
			}
			for _, want := range tc.wantNames {
				if !got[want] {
					t.Fatalf("GetRequestHandlerSchemes = %v, missing %s", names(schemes), want)
				}
			}
		})
	}
}

func TestAuthSchemeProviderRequestHandlerSchemesDegradeToStatic(t *testing.T) {
	t.Parallel()

	resolver := dynamicscheme.NewResolver(errStore{}, fixedClock{}, true, time.Minute)
	inner := newFakeInner(requestHandlerScheme("static"))
	provider := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	schemes, err := provider.GetRequestHandlerSchemes()
	if err != nil {
		t.Fatalf("GetRequestHandlerSchemes error: %v", err)
	}
	if len(schemes) != 1 || schemes[0].Name != "static" {
		t.Fatalf("GetRequestHandlerSchemes = %v, want [static]", names(schemes))
	}
}

// nilMixStore returns a provider listing interleaved with nil elements. It pins
// the end-to-end contract that nil-laden store listings never panic either
// public method; the resolver already drops nil before All() returns, so the
// mergeDynamic guard itself is pinned by the direct mergeDynamic tests.
type nilMixStore struct{ providers []*dynamicscheme.Provider }

func (s nilMixStore) GetProvider(scheme string) (*dynamicscheme.Provider, error) {
	for _, p := range s.providers {
		if p != nil && p.Scheme == scheme {
			return p, nil
		}
	}
	return nil, nil
}
func (s nilMixStore) AllProviders() ([]*dynamicscheme.Provider, error) { return s.providers, nil }
func (nilMixStore) PutProvider(*dynamicscheme.Provider) error          { return nil }
func (nilMixStore) DeleteProvider(string) error                        { return nil }

func assertNames(t *testing.T, label string, got []*auth.Scheme, want []string) {
	t.Helper()
	for i, s := range got {
		if s == nil {
			t.Fatalf("%s: nil element at index %d", label, i)
		}
	}
	gotNames := names(got)
	if len(gotNames) != len(want) {
		t.Fatalf("%s: names = %v, want %v", label, gotNames, want)
	}
	for i := range want {
		if gotNames[i] != want[i] {
			t.Fatalf("%s: names = %v, want %v", label, gotNames, want)
		}
	}
}

func TestMergeDynamicSkipsNilProviders(t *testing.T) {
	t.Parallel()

	shared := requestHandlerScheme("shared")
	cookie := auth.NewScheme("cookie", "cookie")
	static := []*auth.Scheme{shared, cookie}

	cases := map[string]struct {
		providers []*dynamicscheme.Provider
		want      []string
	}{
		"nil at head": {
			providers: []*dynamicscheme.Provider{nil, dynProvider("dyn-a", true), dynProvider("dyn-b", true)},
			want:      []string{"shared", "cookie", "dyn-a", "dyn-b"},
		},
		"nil in middle": {
			providers: []*dynamicscheme.Provider{dynProvider("dyn-a", true), nil, dynProvider("dyn-b", true)},
			want:      []string{"shared", "cookie", "dyn-a", "dyn-b"},
		},
		"nil at tail": {
			providers: []*dynamicscheme.Provider{dynProvider("dyn-a", true), dynProvider("dyn-b", true), nil},
			want:      []string{"shared", "cookie", "dyn-a", "dyn-b"},
		},
		"only nil": {
			providers: []*dynamicscheme.Provider{nil, nil},
			want:      []string{"shared", "cookie"},
		},
		"nil with name conflict": {
			providers: []*dynamicscheme.Provider{nil, dynProvider("shared", true), nil, dynProvider("dyn-b", true), nil},
			want:      []string{"shared", "cookie", "dyn-b"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			merged := mergeDynamic(static, nil, tc.providers)
			assertNames(t, "mergeDynamic", merged, tc.want)
			if merged[0] != shared {
				t.Fatalf("static entry must be kept verbatim at the head")
			}
		})
	}
}

func TestMergeDynamicKeepsStaticNil(t *testing.T) {
	t.Parallel()

	static := []*auth.Scheme{nil, requestHandlerScheme("shared")}
	merged := mergeDynamic(static, nil, []*dynamicscheme.Provider{nil, dynProvider("dyn-a", true)})
	if len(merged) != 3 || merged[0] != nil || merged[1] != static[1] || merged[2] == nil || merged[2].Name != "dyn-a" {
		t.Fatalf("merged = %#v, want [nil shared dyn-a]", merged)
	}
}

func TestAuthSchemeProviderNilProvidersFromStore(t *testing.T) {
	t.Parallel()

	shared := requestHandlerScheme("shared")
	cookie := auth.NewScheme("cookie", "cookie")
	store := nilMixStore{providers: []*dynamicscheme.Provider{
		nil, dynProvider("shared", true), nil, dynProvider("dyn-b", true), nil,
	}}
	resolver := dynamicscheme.NewResolver(store, fixedClock{time.Unix(1_700_000_000, 0)}, true, time.Minute)
	provider := NewAuthSchemeProvider(decorate(newFakeInner(shared, cookie)), nil, resolver, nil)

	all := provider.GetAllSchemes()
	assertNames(t, "GetAllSchemes", all, []string{"shared", "cookie", "dyn-b"})
	if all[0] != shared {
		t.Fatalf("GetAllSchemes: static entry must win on conflict")
	}

	handlers, err := provider.GetRequestHandlerSchemes()
	if err != nil {
		t.Fatalf("GetRequestHandlerSchemes err = %v", err)
	}
	assertNames(t, "GetRequestHandlerSchemes", handlers, []string{"shared", "dyn-b"})
	if handlers[0] != shared {
		t.Fatalf("GetRequestHandlerSchemes: static entry must win on conflict")
	}
}

func TestMergeDynamicReservedShadowsDynamic(t *testing.T) {
	t.Parallel()

	handler := requestHandlerScheme("static")
	cookie := auth.NewScheme("cookie", "cookie")
	providers := []*dynamicscheme.Provider{dynProvider("cookie", true), dynProvider("dyn", true)}

	cases := map[string]struct {
		reserved []*auth.Scheme
		want     []string
	}{
		"nil reserved keeps static-only dedupe": {
			reserved: nil,
			want:     []string{"static", "cookie", "dyn"},
		},
		"reserved name shadows the dynamic row": {
			reserved: []*auth.Scheme{cookie, handler},
			want:     []string{"static", "dyn"},
		},
		"reserved with nil entries": {
			reserved: []*auth.Scheme{nil, cookie, nil, handler, nil},
			want:     []string{"static", "dyn"},
		},
		"reserved only nil": {
			reserved: []*auth.Scheme{nil, nil},
			want:     []string{"static", "cookie", "dyn"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			merged := mergeDynamic([]*auth.Scheme{handler}, tc.reserved, providers)
			assertNames(t, "mergeDynamic", merged, tc.want)
			if merged[0] != handler {
				t.Fatalf("static entry must be kept verbatim at the head")
			}
		})
	}
}

// TestAuthSchemeProviderRequestHandlerNamesMatchAllSchemes pins the invariant
// the authentication middleware relies on: every name in the handler list
// resolves (through GetScheme / GetAllSchemes, static first) to a scheme that
// handles requests, so a dynamic provider shadowed by a static non-handler
// scheme never leaks into the handler list.
func TestAuthSchemeProviderRequestHandlerNamesMatchAllSchemes(t *testing.T) {
	t.Parallel()

	cookie := auth.NewScheme("cookie", "cookie")
	handler := requestHandlerScheme("static")
	inner := newFakeInner(cookie, handler)
	inner.all = []*auth.Scheme{cookie, nil, handler} // nil registry entry must be tolerated
	resolver := enabledResolver(t, dynProvider("cookie", true), dynProvider("dyn", true))
	provider := NewAuthSchemeProvider(decorate(inner), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)

	handlers, err := provider.GetRequestHandlerSchemes()
	if err != nil {
		t.Fatalf("GetRequestHandlerSchemes error: %v", err)
	}
	assertNames(t, "GetRequestHandlerSchemes", handlers, []string{"static", "dyn"})

	got := map[string]bool{}
	for _, scheme := range handlers {
		got[scheme.Name] = true
		if resolved := provider.GetScheme(scheme.Name); resolved == nil || !resolved.HandlesRequests {
			t.Fatalf("GetScheme(%s) = %v, want a request-handling scheme", scheme.Name, resolved)
		}
	}
	want := map[string]bool{}
	for _, scheme := range provider.GetAllSchemes() {
		if scheme != nil && scheme.HandlesRequests {
			want[scheme.Name] = true
		}
	}
	if len(got) != len(want) {
		t.Fatalf("handler names = %v, want the HandlesRequests names of GetAllSchemes %v", got, want)
	}
	for name := range want {
		if !got[name] {
			t.Fatalf("handler names = %v, missing %s from GetAllSchemes", got, name)
		}
	}
}

// flakyStore is a dynamic store whose listing fails while err is set.
type flakyStore struct {
	dynamicscheme.ProviderStore
	err error
}

func (s *flakyStore) AllProviders() ([]*dynamicscheme.Provider, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.ProviderStore.AllProviders()
}

// unregisteredDefaultPipeline drives authcore.Middleware over provider and
// returns a function that serves n requests, fails unless each reaches
// downstream anonymously, and returns the whole log so far.
func unregisteredDefaultPipeline(t *testing.T, provider auth.SchemeProvider) func(n int) string {
	t.Helper()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	calls := 0
	pipeline := authcore.Middleware(provider, logger, "")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if authcore.ResultFromContext(r.Context()) != nil {
			t.Error("request must proceed anonymously")
		}
		calls++
	}))
	return func(n int) string {
		t.Helper()
		before := calls
		for range n {
			pipeline.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		}
		if got := calls - before; got != n {
			t.Fatalf("downstream calls = %d, want %d", got, n)
		}
		return logBuf.String()
	}
}

// staticRegistry is the real static registry with "cookie" registered.
func staticRegistry(t *testing.T, defaultName string) auth.SchemeProvider {
	t.Helper()
	options := auth.NewOptions()
	options.DefaultAuthenticateScheme = defaultName
	registry := authcore.NewSchemeProvider(options)
	if err := registry.AddScheme(auth.NewScheme("cookie", "handler")); err != nil {
		t.Fatalf("AddScheme: %v", err)
	}
	return registry
}

const unregisteredDefaultWarning = `msg="default authentication skipped" scheme=ext error="configured default authentication scheme is not registered"`

// TestAuthSchemeProviderUnregisteredDefaultWarning verifies the middleware's
// unregistered-default warning through the dynamic wrapper.
func TestAuthSchemeProviderUnregisteredDefaultWarning(t *testing.T) {
	t.Parallel()

	registered := staticRegistry(t, "ext")
	if err := registered.AddScheme(auth.NewScheme("ext", "handler")); err != nil {
		t.Fatalf("AddScheme: %v", err)
	}
	disabled := dynamicscheme.NewResolver(nil, nil, false, 0)
	cases := map[string]struct {
		inner    *wicket.Decorator[auth.SchemeProvider]
		resolver *dynamicscheme.Resolver
		want     int
	}{
		"unresolved":                 {decorate(staticRegistry(t, "ext")), enabledResolver(t), 1},
		"dynamic row disabled":       {decorate(staticRegistry(t, "ext")), enabledResolver(t, dynProvider("ext", false)), 1},
		"dynamic subsystem disabled": {decorate(staticRegistry(t, "ext")), disabled, 1},
		"nil resolver":               {decorate(staticRegistry(t, "ext")), nil, 1},
		"resolved dynamically":       {decorate(staticRegistry(t, "ext")), enabledResolver(t, dynProvider("ext", true)), 0},
		"registered statically":      {decorate(registered), enabledResolver(t), 0},
		"not configured":             {decorate(staticRegistry(t, "")), enabledResolver(t), 0},
		"inner without reporting":    {decorate(newFakeInner()), enabledResolver(t), 0},
		"nil inner":                  {nil, enabledResolver(t), 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := NewAuthSchemeProvider(tc.inner, &config_options.DynamicProviderOptions{Enabled: true}, tc.resolver, nil)
			logs := unregisteredDefaultPipeline(t, p)(3)
			if got := strings.Count(logs, unregisteredDefaultWarning); got != tc.want {
				t.Fatalf("warnings = %d, want %d; log: %s", got, tc.want, logs)
			}
			if tc.want == 0 && strings.Contains(logs, "not registered") {
				t.Fatalf("unexpected warning; log: %s", logs)
			}
		})
	}
}

// TestAuthSchemeProviderUnregisteredDefaultStoreFailure verifies that a dynamic
// store failure neither warns nor consumes the dedupe, and that the outcome
// after recovery depends on whether the dynamic store has the name.
func TestAuthSchemeProviderUnregisteredDefaultStoreFailure(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		providers []*dynamicscheme.Provider
		want      int
	}{
		"still unregistered after recovery": {nil, 1},
		"resolved after recovery":           {[]*dynamicscheme.Provider{dynProvider("ext", true)}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := &flakyStore{ProviderStore: dynamicscheme.NewMemoryStore(), err: errors.New("boom")}
			for _, provider := range tc.providers {
				if err := store.PutProvider(provider); err != nil {
					t.Fatalf("seed store: %v", err)
				}
			}
			resolver := dynamicscheme.NewResolver(store, nil, true, 0)
			p := NewAuthSchemeProvider(decorate(staticRegistry(t, "ext")), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)
			serve := unregisteredDefaultPipeline(t, p)

			if logs := serve(2); strings.Contains(logs, "not registered") {
				t.Fatalf("store failure must not warn; log: %s", logs)
			}
			store.err = nil
			logs := serve(3)
			if got := strings.Count(logs, unregisteredDefaultWarning); got != tc.want {
				t.Fatalf("warnings after recovery = %d, want %d; log: %s", got, tc.want, logs)
			}
			if p.GetDefaultAuthenticateScheme() != nil {
				t.Fatal("a dynamic scheme must not become the default")
			}
		})
	}
}

// recordingHandlers is an auth.HandlerProvider that resolves any non-empty
// scheme to a handler, so a call is recorded if the service dispatches one.
type recordingHandlers struct{ calls []string }

func (h *recordingHandlers) GetHandler(_ *http.Request, _ http.ResponseWriter, scheme string) (auth.Handler, error) {
	if scheme == "" {
		return nil, nil
	}
	return recordingHandler{h}, nil
}

type recordingHandler struct{ owner *recordingHandlers }

func (recordingHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}
func (recordingHandler) Authenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (h recordingHandler) record(verb string) error {
	h.owner.calls = append(h.owner.calls, verb)
	return nil
}
func (h recordingHandler) Challenge(*auth.Properties) error { return h.record("challenge") }
func (h recordingHandler) Forbid(*auth.Properties) error    { return h.record("forbid") }
func (h recordingHandler) SignIn(*claims.ClaimsPrincipal, *auth.Properties) error {
	return h.record("sign-in")
}
func (h recordingHandler) SignOut(*auth.Properties) error { return h.record("sign-out") }

// serviceVerbs drives each operation with an empty scheme.
var serviceVerbs = map[string]func(*authcore.Service) error{
	"challenge": func(s *authcore.Service) error {
		return s.Challenge(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", nil)
	},
	"forbid": func(s *authcore.Service) error {
		return s.Forbid(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", nil)
	},
	"sign-in": func(s *authcore.Service) error {
		return s.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", claims.NewClaimsPrincipal(), nil)
	},
	"sign-out": func(s *authcore.Service) error {
		return s.SignOut(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", nil)
	},
}

// verbDefault is the name configured as the default of verb by verbRegistry.
func verbDefault(verb string) string { return "ext-" + verb }

// verbRegistry is the real static registry with a distinct default per
// operation; only the given names are registered.
func verbRegistry(t *testing.T, registered ...string) auth.SchemeProvider {
	t.Helper()
	options := auth.NewOptions()
	options.DefaultChallengeScheme = verbDefault("challenge")
	options.DefaultForbidScheme = verbDefault("forbid")
	options.DefaultSignInScheme = verbDefault("sign-in")
	options.DefaultSignOutScheme = verbDefault("sign-out")
	registry := authcore.NewSchemeProvider(options)
	for _, name := range registered {
		if err := registry.AddScheme(auth.NewScheme(name, "handler")); err != nil {
			t.Fatalf("AddScheme: %v", err)
		}
	}
	return registry
}

// assertVerb runs verb with an empty scheme over p; want is "error", "noop" or
// "called".
func assertVerb(t *testing.T, p auth.SchemeProvider, verb, want string) {
	t.Helper()
	handlers := &recordingHandlers{}
	err := serviceVerbs[verb](authcore.NewService(p, handlers))
	if want == "error" {
		if !errors.Is(err, wicket.InvalidOperationException) || !strings.Contains(err.Error(), `"`+verbDefault(verb)+`"`) {
			t.Fatalf("error = %v, want InvalidOperationException naming %q", err, verbDefault(verb))
		}
	} else if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantCalls := ""
	if want == "called" {
		wantCalls = verb
	}
	if got := strings.Join(handlers.calls, ","); got != wantCalls {
		t.Fatalf("handler calls = %q, want %q", got, wantCalls)
	}
}

// TestAuthSchemeProviderUnregisteredDefaultServiceError verifies the service's
// unregistered-default error through the dynamic wrapper.
func TestAuthSchemeProviderUnregisteredDefaultServiceError(t *testing.T) {
	t.Parallel()

	for verb := range serviceVerbs {
		name := verbDefault(verb)
		cases := map[string]struct {
			inner    *wicket.Decorator[auth.SchemeProvider]
			resolver *dynamicscheme.Resolver
			want     string
		}{
			"dynamic row missing":        {decorate(verbRegistry(t)), enabledResolver(t), "error"},
			"dynamic row disabled":       {decorate(verbRegistry(t)), enabledResolver(t, dynProvider(name, false)), "error"},
			"dynamic subsystem disabled": {decorate(verbRegistry(t)), dynamicscheme.NewResolver(nil, nil, false, 0), "error"},
			"nil resolver":               {decorate(verbRegistry(t)), nil, "error"},
			"resolved dynamically":       {decorate(verbRegistry(t)), enabledResolver(t, dynProvider(name, true)), "noop"},
			"registered statically":      {decorate(verbRegistry(t, name)), enabledResolver(t), "called"},
			"not configured":             {decorate(staticRegistry(t, "")), enabledResolver(t), "noop"},
			"inner without reporting":    {decorate(newFakeInner()), enabledResolver(t), "noop"},
			"nil inner":                  {nil, enabledResolver(t), "noop"},
		}
		for label, tc := range cases {
			t.Run(verb+"/"+label, func(t *testing.T) {
				t.Parallel()
				p := NewAuthSchemeProvider(tc.inner, &config_options.DynamicProviderOptions{Enabled: true}, tc.resolver, nil)
				assertVerb(t, p, verb, tc.want)
			})
		}
	}
}

// TestAuthSchemeProviderUnregisteredDefaultServiceStoreFailure verifies that a
// dynamic store failure is a silent no-op and that the error surfaces once the
// store recovers without the name.
func TestAuthSchemeProviderUnregisteredDefaultServiceStoreFailure(t *testing.T) {
	t.Parallel()

	for verb := range serviceVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Parallel()
			store := &flakyStore{ProviderStore: dynamicscheme.NewMemoryStore(), err: errors.New("boom")}
			resolver := dynamicscheme.NewResolver(store, nil, true, 0)
			p := NewAuthSchemeProvider(decorate(verbRegistry(t)), &config_options.DynamicProviderOptions{Enabled: true}, resolver, nil)
			assertVerb(t, p, verb, "noop")
			store.err = nil
			assertVerb(t, p, verb, "error")
		})
	}
}
