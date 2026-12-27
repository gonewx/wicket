// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gonewx/wicket"
)

func TestProtectedResourceErrorResultOnTheWire(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		err         error
		description string
		wantStatus  int
		wantHeader  string
	}{
		"no description": {
			err:        wicket.ProtectedResourceErrorsInvalidToken,
			wantStatus: http.StatusUnauthorized,
			wantHeader: `Bearer realm="wicket", error="invalid_token"`,
		},
		"with description": {
			err:         wicket.ProtectedResourceErrorsInvalidToken,
			description: "bad",
			wantStatus:  http.StatusUnauthorized,
			wantHeader:  `Bearer realm="wicket", error="invalid_token", error_description="bad"`,
		},
		"escaped description": {
			err:         wicket.ProtectedResourceErrorsInvalidToken,
			description: "a\"b\\c\x01",
			wantStatus:  http.StatusUnauthorized,
			wantHeader:  `Bearer realm="wicket", error="invalid_token", error_description="a\"b\\c"`,
		},
		"expired token": {
			err:         wicket.ProtectedResourceErrorsExpiredToken,
			description: "anything",
			wantStatus:  http.StatusUnauthorized,
			wantHeader:  `Bearer realm="wicket", error="invalid_token", error_description="The access token expired"`,
		},
		"insufficient scope": {
			err:        wicket.ProtectedResourceErrorsInsufficientScope,
			wantStatus: http.StatusForbidden,
			wantHeader: `Bearer realm="wicket", error="insufficient_scope"`,
		},
		"nil error": {
			err:        nil,
			wantStatus: http.StatusUnauthorized,
			wantHeader: `Bearer realm="wicket", error="invalid_token"`,
		},
		"unknown error": {
			err:        errors.New("invalid scope"),
			wantStatus: http.StatusUnauthorized,
			wantHeader: `Bearer realm="wicket", error="invalid_token"`,
		},
		"invalid request": {
			err:        wicket.ProtectedResourceErrorsInvalidRequest,
			wantStatus: http.StatusBadRequest,
			wantHeader: `Bearer realm="wicket", error="invalid_request"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := NewProtectedResourceErrorResult(tc.err, tc.description)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := result.Execute(w, r); err != nil {
					t.Errorf("Execute: %v", err)
				}
			}))
			defer server.Close()

			response, err := server.Client().Get(server.URL)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()

			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode, tc.wantStatus)
			}
			if got := response.Header.Values("WWW-Authenticate"); len(got) != 1 || got[0] != tc.wantHeader {
				t.Fatalf("challenge = %q, want exactly %q", got, tc.wantHeader)
			}
			if got := response.Header.Values("Cache-Control"); !slices.Contains(got, "no-store") {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if result.Error != tc.err || result.ErrorDescription != tc.description {
				t.Fatalf("result fields rewritten to %v / %q", result.Error, result.ErrorDescription)
			}
		})
	}
}
