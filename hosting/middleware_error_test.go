// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// errHandler fails every request with err.
type errHandler struct{ err error }

func (h errHandler) Process(http.ResponseWriter, *http.Request) error { return h.err }

// stubRouter returns handler and err from every Find.
type stubRouter struct {
	handler EndpointHandler
	err     error
}

func (s stubRouter) Find(*http.Request) (EndpointHandler, error) { return s.handler, s.err }

// metadataErrRouter matches nothing on the request path but fails the
// authorization server metadata lookup.
type metadataErrRouter struct{ err error }

func (s metadataErrRouter) Find(r *http.Request) (EndpointHandler, error) {
	if r.URL.Path == "/.well-known/oauth-authorization-server" {
		return nil, s.err
	}
	return nil, nil
}

func TestMiddlewareErrorsAnswerFixedInternalServerError(t *testing.T) {
	t.Parallel()

	const secret = "store dsn=postgres://user:hunter2@db/secret"
	cases := []struct {
		name   string
		router EndpointRouter
		path   string
		msg    string
	}{
		{"handler process error", stubRouter{handler: errHandler{err: errors.New(secret)}}, "/connect/token", "hosting: endpoint handler failed"},
		{"router find error", stubRouter{err: errors.New(secret)}, "/connect/token", "hosting: endpoint routing failed"},
		{"metadata route error", metadataErrRouter{err: errors.New(secret)}, "/.well-known/oauth-authorization-server/tenant", "hosting: endpoint routing failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			logger, buf := newBufferLogger()
			parent := &parentScope{child: &closeErrScope{}}
			nextCalled := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })
			h := NewMiddleware(logger, tc.router).Use(next)

			r := httptest.NewRequest(http.MethodPost, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r.WithContext(ContextWithScope(r.Context(), parent)))

			if nextCalled {
				t.Fatal("next handler called on error")
			}
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
			}
			if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Fatalf("Content-Type = %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := rec.Body.String(); got != "Internal Server Error\n" {
				t.Fatalf("body = %q, want %q", got, "Internal Server Error\n")
			}
			if strings.Contains(rec.Body.String(), "hunter2") {
				t.Fatal("body leaks the error text")
			}
			out := buf.String()
			for _, want := range []string{"level=ERROR", tc.msg, "method=POST", "path=" + tc.path, "hunter2"} {
				if !strings.Contains(out, want) {
					t.Fatalf("log output %q missing %q", out, want)
				}
			}
		})
	}
}

// redactedErr has a fixed text and unwraps to a cause holding a secret, as
// the services' store errors do.
type redactedErr struct{ cause error }

func (e *redactedErr) Error() string { return "refresh token store read failed" }

func (e *redactedErr) Unwrap() error { return e.cause }

// The middleware logs an error by its text: a cause reachable only through
// Unwrap does not reach the log.
func TestMiddlewareLogsTheTextOfARedactedError(t *testing.T) {
	t.Parallel()

	cause := errors.New("store dsn=postgres://user:hunter2@db/secret")
	err := &redactedErr{cause: cause}
	if !errors.Is(err, cause) {
		t.Fatal("the redacted error does not reach its cause")
	}
	logger, buf := newBufferLogger()
	h := NewMiddleware(logger, stubRouter{handler: errHandler{err: err}}).Use(http.NotFoundHandler())

	r := httptest.NewRequest(http.MethodPost, "/connect/token", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r.WithContext(ContextWithScope(r.Context(), &parentScope{child: &closeErrScope{}})))

	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "Internal Server Error\n" {
		t.Fatalf("response = %d %q, want the fixed 500", rec.Code, rec.Body.String())
	}
	out := buf.String()
	for _, want := range []string{"level=ERROR", "hosting: endpoint handler failed", "refresh token store read failed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "hunter2") {
		t.Fatalf("log output carries the cause: %q", out)
	}
}
