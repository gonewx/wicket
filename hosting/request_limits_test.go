// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"
)

// limitedScope holds the limits of a host that builds the middleware itself.
type limitedScope struct {
	closeErrScope
	limits any
}

func (s *limitedScope) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[*RequestLimits]() {
		return s.limits
	}
	return nil
}

// limitedParent hands out scope.
type limitedParent struct {
	parentScope
	scope *limitedScope
}

func (p *limitedParent) CreateScope() godi.Scope { return p.scope }

// formReader answers with the size of the pad parameter.
type formReader struct{}

func (formReader) Process(w http.ResponseWriter, r *http.Request) error {
	if err := r.ParseForm(); err != nil || len(r.PostForm.Get("pad")) == 0 {
		w.WriteHeader(http.StatusBadRequest)
	}
	return nil
}

func TestDefaultFormLimitWithoutASetting(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		limits any
		limit  int
	}{
		"none":     {nil, DefaultMaxFormBodyBytes},
		"nil":      {(*RequestLimits)(nil), DefaultMaxFormBodyBytes},
		"zero":     {&RequestLimits{}, DefaultMaxFormBodyBytes},
		"negative": {&RequestLimits{MaxFormBodyBytes: -1}, DefaultMaxFormBodyBytes},
		"set":      {&RequestLimits{MaxFormBodyBytes: 100}, 100},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logger, _ := newBufferLogger()
			handler := NewMiddleware(logger, stubRouter{handler: formReader{}}).Use(http.NotFoundHandler())
			parent := &limitedParent{scope: &limitedScope{limits: tc.limits}}
			for size, want := range map[int]int{tc.limit: http.StatusOK, tc.limit + 1: http.StatusRequestEntityTooLarge} {
				r := httptest.NewRequest(http.MethodPost, "/connect/token", strings.NewReader("pad="+strings.Repeat("a", size-4)))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r.WithContext(ContextWithScope(r.Context(), parent)))
				if rec.Code != want {
					t.Errorf("%d bytes: %d, want %d", size, rec.Code, want)
				}
			}
		})
	}
}

// countingBody counts how often it is read.
type countingBody struct {
	io.Reader
	reads int
}

func (b *countingBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}

func (*countingBody) Close() error { return nil }

func TestAnnouncedOversizeFormIsNotRead(t *testing.T) {
	t.Parallel()

	logger, _ := newBufferLogger()
	handler := NewMiddleware(logger, stubRouter{handler: formReader{}}).Use(http.NotFoundHandler())
	parent := &limitedParent{scope: &limitedScope{limits: &RequestLimits{MaxFormBodyBytes: 100}}}
	send := func(length int64) (*countingBody, int) {
		body := &countingBody{Reader: strings.NewReader("pad=" + strings.Repeat("a", int(length)-4))}
		r := httptest.NewRequest(http.MethodPost, "/connect/token", body)
		r.ContentLength = length
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r.WithContext(ContextWithScope(r.Context(), parent)))
		return body, rec.Code
	}
	if body, code := send(101); code != http.StatusRequestEntityTooLarge || body.reads != 0 {
		t.Errorf("above the limit: %d after %d reads, want 413 after none", code, body.reads)
	}
	if body, code := send(100); code != http.StatusOK || body.reads == 0 {
		t.Errorf("at the limit: %d after %d reads, want 200 after some", code, body.reads)
	}
}
