// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/trustedproxy"
)

// ScopeMiddleware opens a per-request child scope of root and attaches it to the request context.
// input: root provider/request -> behavior: create child scope, store it in request context, close it after
// the request and log a Close failure via a root-resolved *slog.Logger (fallback slog.Default) -> output: wrapped handler.
// It also stores the TrustedProxy options of the *config/options.WicketOptions resolved from the new scope in the
// request context (trustedproxy.WithOptions), so cookies built with the SameAsRequest secure policy follow the
// scheme forwarded by a trusted proxy. When the options cannot be resolved, or their TrustedProxy is nil,
// trustedproxy.FromContext reports nil downstream; a failed lookup is logged at Warn level.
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
			ctx := ContextWithScope(r.Context(), scope)
			if options := resolveWicketOptions(scope, resolveLogger); options != nil {
				ctx = trustedproxy.WithOptions(ctx, options.TrustedProxy)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// resolveWicketOptions resolves the server options from a request scope, or
// returns nil when they are not registered or cannot be resolved; a panicking
// lookup is logged at Warn level through logger.
func resolveWicketOptions(scope godi.Provider, logger func() *slog.Logger) (options *config_options.WicketOptions) {
	defer func() {
		if r := recover(); r != nil {
			options = nil
			l := logger()
			if l == nil {
				l = slog.Default()
			}
			l.Warn("hosting: WicketOptions lookup failed; trusted proxy options not stored in request context",
				slog.Any("panic", r))
		}
	}()
	if o, ok := godi.Get[*config_options.WicketOptions](scope); ok {
		return o
	}
	return nil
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
