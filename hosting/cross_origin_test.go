// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
)

// accessScope resolves the cross-origin access and nothing else.
type accessScope struct {
	closeErrScope
	access *CrossOriginAccess
}

func (s *accessScope) GetService(service reflect.Type) any {
	if service == reflect.TypeFor[*CrossOriginAccess]() {
		return s.access
	}
	return nil
}

func (s *accessScope) CreateScope() godi.Scope { return s }

// A page has to be able to read that the server failed.
func TestCrossOriginAnswerOfAFailedRequest(t *testing.T) {
	const origin = "https://app.example"
	access, err := NewCrossOriginAccess(config_options.NewWicketOptions(), func(_ context.Context, _ godi.Provider, asked string) bool { return asked == origin })
	if err != nil {
		t.Fatal(err)
	}
	logger, _ := newBufferLogger()
	h := NewMiddleware(logger, stubRouter{handler: errHandler{err: errors.New("down")}}).Use(http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodPost, "/connect/token", nil)
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ContextWithScope(r.Context(), &accessScope{access: access})))
	if w.Code != http.StatusInternalServerError || w.Header().Get("Access-Control-Allow-Origin") != origin || w.Header().Get("Vary") != "Origin" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

func TestCrossOriginAccessNeedsADecision(t *testing.T) {
	if _, err := NewCrossOriginAccess(config_options.NewWicketOptions(), nil); err == nil {
		t.Error("an access without a decision about origins is built")
	}
}
