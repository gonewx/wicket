// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"
)

var loggerType = reflect.TypeFor[*slog.Logger]()

// closeErrProvider is a fake root provider whose child scopes fail on Close
// with closeErr (nil means success) and which optionally exposes a logger.
type closeErrProvider struct {
	logger      *slog.Logger
	closeErr    error
	scopes      []*closeErrScope
	resolved    int
	panicLookup bool
}

func (p *closeErrProvider) GetService(t reflect.Type) any {
	if t == loggerType && p.panicLookup {
		panic(godi.ErrProviderClosed)
	}
	if t == loggerType && p.logger != nil {
		p.resolved++
		return p.logger
	}
	return nil
}
func (p *closeErrProvider) IsService(reflect.Type) bool              { return false }
func (p *closeErrProvider) IsKeyedService(reflect.Type, any) bool    { return false }
func (p *closeErrProvider) GetKeyedService(reflect.Type, any) any    { return nil }
func (p *closeErrProvider) GetKeyedServices(reflect.Type, any) []any { return nil }
func (p *closeErrProvider) Close() error                             { return nil }
func (p *closeErrProvider) CreateScope() godi.Scope {
	s := &closeErrScope{err: p.closeErr}
	p.scopes = append(p.scopes, s)
	return s
}

type closeErrScope struct {
	err    error
	closes int
}

func (s *closeErrScope) GetService(reflect.Type) any              { return nil }
func (s *closeErrScope) IsService(reflect.Type) bool              { return false }
func (s *closeErrScope) IsKeyedService(reflect.Type, any) bool    { return false }
func (s *closeErrScope) GetKeyedService(reflect.Type, any) any    { return nil }
func (s *closeErrScope) GetKeyedServices(reflect.Type, any) []any { return nil }
func (s *closeErrScope) CreateScope() godi.Scope                  { return s }
func (s *closeErrScope) Close() error                             { s.closes++; return s.err }

// parentScope hands out a configurable child scope from CreateScope, standing in
// for the request scope ScopeMiddleware installs ahead of Middleware.Use.
type parentScope struct {
	closeErrScope
	child *closeErrScope
}

func (s *parentScope) CreateScope() godi.Scope { return s.child }

// nilRouter never matches, so Middleware.Use falls through to next.
type nilRouter struct{}

func (nilRouter) Find(*http.Request) (EndpointHandler, error) { return nil, nil }

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newBufferLogger() (*slog.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusTeapot)
	_, _ = w.Write([]byte("body"))
})

func serve(t *testing.T, h http.Handler, r *http.Request) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusTeapot || rec.Body.String() != "body" {
		t.Fatalf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), http.StatusTeapot, "body")
	}
}

func assertCloseLogged(t *testing.T, out, errText string) {
	t.Helper()
	for _, want := range []string{"level=ERROR", "hosting: request scope close failed", "method=POST", "path=/connect/x", errText} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output %q missing %q", out, want)
		}
	}
}

func TestScopeMiddlewareCloseSuccessLogsNothing(t *testing.T) {
	t.Parallel()

	logger, buf := newBufferLogger()
	root := &closeErrProvider{logger: logger}
	serve(t, ScopeMiddleware(root)(okHandler), httptest.NewRequest(http.MethodPost, "/connect/x", nil))

	if got := buf.String(); got != "" {
		t.Fatalf("log output = %q, want empty on successful close", got)
	}
	if root.resolved != 0 {
		t.Fatalf("logger resolved %d times on success path, want 0", root.resolved)
	}
	if len(root.scopes) != 1 || root.scopes[0].closes != 1 {
		t.Fatalf("scope closes = %+v, want exactly one close", root.scopes)
	}
}

func TestScopeMiddlewareCloseFailureLogsToRootLogger(t *testing.T) {
	t.Parallel()

	logger, buf := newBufferLogger()
	root := &closeErrProvider{logger: logger, closeErr: errors.New("dispose boom")}
	serve(t, ScopeMiddleware(root)(okHandler), httptest.NewRequest(http.MethodPost, "/connect/x", nil))

	assertCloseLogged(t, buf.String(), "dispose boom")
	if len(root.scopes) != 1 || root.scopes[0].closes != 1 {
		t.Fatalf("scope closes = %+v, want exactly one close", root.scopes)
	}
}

// Not parallel: swaps the process-wide default logger.
func TestScopeMiddlewareCloseFailureFallsBackToDefaultLogger(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	logger, buf := newBufferLogger()
	slog.SetDefault(logger)

	root := &closeErrProvider{closeErr: errors.New("default boom")}
	serve(t, ScopeMiddleware(root)(okHandler), httptest.NewRequest(http.MethodPost, "/connect/x", nil))

	assertCloseLogged(t, buf.String(), "default boom")
}

// Not parallel: swaps the process-wide default logger.
func TestScopeMiddlewareCloseFailureClosedRootFallsBackToDefaultLogger(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	logger, buf := newBufferLogger()
	slog.SetDefault(logger)

	root := &closeErrProvider{panicLookup: true, closeErr: errors.New("closed root boom")}
	serve(t, ScopeMiddleware(root)(okHandler), httptest.NewRequest(http.MethodPost, "/connect/x", nil))

	assertCloseLogged(t, buf.String(), "closed root boom")
}

func TestMiddlewareChildScopeCloseFailureLogsToInjectedLogger(t *testing.T) {
	t.Parallel()

	logger, buf := newBufferLogger()
	child := &closeErrScope{err: errors.New("child boom")}
	parent := &parentScope{child: child}

	h := NewMiddleware(logger, nilRouter{}).Use(okHandler)
	r := httptest.NewRequest(http.MethodPost, "/connect/x", nil)
	serve(t, h, r.WithContext(ContextWithScope(r.Context(), parent)))

	assertCloseLogged(t, buf.String(), "child boom")
	if child.closes != 1 {
		t.Fatalf("child scope closes = %d, want 1", child.closes)
	}
}

func TestMiddlewareChildScopeCloseSuccessLogsNothing(t *testing.T) {
	t.Parallel()

	logger, buf := newBufferLogger()
	child := &closeErrScope{}
	parent := &parentScope{child: child}

	h := NewMiddleware(logger, nilRouter{}).Use(okHandler)
	r := httptest.NewRequest(http.MethodPost, "/connect/x", nil)
	serve(t, h, r.WithContext(ContextWithScope(r.Context(), parent)))

	if got := buf.String(); got != "" {
		t.Fatalf("log output = %q, want empty on successful close", got)
	}
	if child.closes != 1 {
		t.Fatalf("child scope closes = %d, want 1", child.closes)
	}
}

// Not parallel: swaps the process-wide default logger.
func TestMiddlewareChildScopeCloseFailureNilLoggerFallsBackToDefault(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	logger, buf := newBufferLogger()
	slog.SetDefault(logger)

	parent := &parentScope{child: &closeErrScope{err: errors.New("nil logger boom")}}
	h := NewMiddleware(nil, nilRouter{}).Use(okHandler)
	r := httptest.NewRequest(http.MethodPost, "/connect/x", nil)
	serve(t, h, r.WithContext(ContextWithScope(r.Context(), parent)))

	assertCloseLogged(t, buf.String(), "nil logger boom")
}
