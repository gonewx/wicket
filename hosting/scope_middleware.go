// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"
)

// ScopeMiddleware opens a per-request child scope of root and attaches it to the request context.
// input: root provider/request -> behavior: create child scope, store it in request context, close it after
// the request and log a Close failure via a root-resolved *slog.Logger (fallback slog.Default) -> output: wrapped handler.
func ScopeMiddleware(root godi.Provider) func(http.Handler) http.Handler {
	resolveLogger := func() (logger *slog.Logger) {
		// A closed root panics on lookup (godi.ErrProviderClosed); never let that
		// replace the close error being reported.
		defer func() {
			if recover() != nil {
				logger = slog.Default()
			}
		}()
		if l, ok := godi.Get[*slog.Logger](root); ok && l != nil {
			return l
		}
		return slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope := root.CreateScope()
			defer closeRequestScope(scope, resolveLogger, r)
			next.ServeHTTP(w, r.WithContext(ContextWithScope(r.Context(), scope)))
		})
	}
}

// closeRequestScope closes a per-request scope and logs a failure at Error level.
// input: scope/lazy logger/request -> behavior: Close, resolve logger only on error -> output: none.
func closeRequestScope(scope godi.Scope, logger func() *slog.Logger, r *http.Request) {
	err := scope.Close()
	if err == nil {
		return
	}
	l := logger()
	if l == nil {
		l = slog.Default()
	}
	l.ErrorContext(r.Context(), "hosting: request scope close failed",
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.Any("error", err),
	)
}
