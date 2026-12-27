// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

// TestMethodNotAllowedCarriesAllowHeader pins that every handler answering 405
// names the methods it serves in the Allow header (RFC 9110 §15.5.6). Each
// handler is built over nil dependencies: the method check runs before any of
// them is reached.
func TestMethodNotAllowedCarriesAllowHeader(t *testing.T) {
	t.Parallel()

	options := func() *config_options.WicketOptions {
		return config_options.NewWicketOptions()
	}
	logger := quietLogger()

	for name, tt := range map[string]struct {
		process func(w http.ResponseWriter, r *http.Request) error
		method  string
		allow   string
	}{
		"discovery keys": {
			process: NewDiscoveryKeyHandler(nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "GET, HEAD",
		},
		"check session": {
			process: NewCheckSessionHandler(options(), logger).Process,
			method:  http.MethodDelete, allow: "GET, HEAD",
		},
		"authorization server metadata": {
			process: NewAuthorizationServerMetadataHandler(nil).Process,
			method:  http.MethodDelete, allow: "GET, HEAD",
		},
		"authorize callback": {
			process: NewAuthorizeCallbackHandlerWithOptions(nil, nil, nil, nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "GET",
		},
		"discovery": {
			process: NewDiscoveryHandler(nil, nil, nil, options(), nil, nil, nil, logger).Process,
			method:  http.MethodDelete, allow: "GET, HEAD",
		},
		"end session callback": {
			process: NewEndSessionCallbackHandler(nil, nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "GET",
		},
		"introspection": {
			process: NewIntrospectionHandlerWithOptions(nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"pushed authorization request": {
			process: NewPushedAuthorizationRequestHandler(nil, nil, nil, logger).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"device authorization": {
			process: NewDeviceAuthorizationHandler(nil, nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"token revocation": {
			process: NewTokenRevocationHandler(nil, nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"token": {
			process: NewTokenHandlerWithOptions(nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"backchannel authentication": {
			process: NewBackchannelAuthenticationHandlerWithOptions(nil, nil, options()).Process,
			method:  http.MethodDelete, allow: "POST",
		},
		"end session": {
			process: NewEndSessionHandler(nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "GET, POST",
		},
		"user info": {
			process: NewUserInfoHandler(nil, nil, nil, options(), logger).Process,
			method:  http.MethodDelete, allow: "GET, POST",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorder := httptest.NewRecorder()
			if err := tt.process(recorder, httptest.NewRequest(tt.method, "https://wicket.test/endpoint", nil)); err != nil {
				t.Fatalf("Process error = %v, want nil", err)
			}
			if recorder.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405", recorder.Code)
			}
			if got := recorder.Header().Values("Allow"); len(got) != 1 || got[0] != tt.allow {
				t.Fatalf("Allow = %q, want %q", got, tt.allow)
			}
			if recorder.Body.Len() != 0 {
				t.Fatalf("body = %q, want empty", recorder.Body.String())
			}
		})
	}
}
