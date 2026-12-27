// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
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
