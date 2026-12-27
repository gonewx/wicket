// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/internal/signing"
)

type Middleware struct {
	logger *slog.Logger
	router EndpointRouter
}

func NewMiddleware(logger *slog.Logger, router EndpointRouter) *Middleware {
	return &Middleware{logger: logger, router: router}
}

// closeLogger returns the injected logger, or slog.Default when none was injected.
func (m *Middleware) closeLogger() *slog.Logger {
	if m.logger != nil {
		return m.logger
	}
	return slog.Default()
}

func (m *Middleware) Use(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parent := ScopeFrom(r.Context())
		if parent == nil {
			next.ServeHTTP(w, r)
			return
		}
		scope := parent.CreateScope()
		defer closeRequestScope(scope, m.closeLogger, r)

		if httpAccessor, ok := godi.Get[accessor.HttpContextAccessor](scope); ok {
			httpAccessor.SetRequest(r)
			if responseAccessor, ok := httpAccessor.(accessor.HttpResponseWriterAccessor); ok {
				responseAccessor.SetResponseWriter(w)
			}
		}

		r = r.WithContext(ContextWithScope(r.Context(), scope))
		handler, err := m.router.Find(r)
		if err != nil {
			m.failRequest(w, r, "hosting: endpoint routing failed", err)
			return
		}
		if handler == nil {
			handler, err = findAuthorizationServerMetadataHandler(m.router, r)
			if err != nil {
				m.failRequest(w, r, "hosting: endpoint routing failed", err)
				return
			}
		}
		if handler == nil {
			next.ServeHTTP(w, r)
			return
		}
		if access, ok := godi.Get[*CrossOriginAccess](scope); ok && access.answer(w, r, scope) {
			return
		}
		if !m.limitForm(w, r, scope) {
			return
		}
		// Only requests to the server's own endpoints: a handler of the host may
		// run for as long as it likes and has to see every change of the
		// signing credentials.
		r = r.WithContext(signing.ForRequest(r.Context()))
		if err := handler.Process(w, r); err != nil {
			m.failRequest(w, r, "hosting: endpoint handler failed", err)
		}
	})
}

// internalServerErrorBody is the whole response body written when routing or
// an endpoint handler fails.
const internalServerErrorBody = "Internal Server Error\n"

// failRequest logs err at error level and answers the request with the fixed
// internal server error response, so no detail of the failure reaches the
// caller.
func (m *Middleware) failRequest(w http.ResponseWriter, r *http.Request, msg string, err error) {
	m.closeLogger().Error(msg, "method", r.Method, "path", r.URL.Path, "error", err)
	writeInternalServerError(w)
}

// writeInternalServerError writes the fixed 500 response: no protocol error,
// no detail of the failure, and not cacheable.
func writeInternalServerError(w http.ResponseWriter) {
	h := w.Header()
	// A length a handler may have set no longer matches the body.
	h.Del("Content-Length")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(internalServerErrorBody))
}
