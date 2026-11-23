// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gonewx/wicket"
)

func TestBearerAndDPoPChallengeResultOnTheWire(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		err         error
		description string
		algorithms  []string
		nonce       string
		wantStatus  int
		wantHeaders []string
		wantNonce   []string
	}{
		"no token": {
			err: wicket.ProtectedResourceErrorsInvalidToken, algorithms: []string{"ES256", "PS256"}, wantStatus: http.StatusUnauthorized,
			wantHeaders: []string{`Bearer realm="wicket", error="invalid_token"`, `DPoP algs="ES256 PS256"`},
		},
		"without algorithms": {
			err: wicket.ProtectedResourceErrorsInvalidToken, wantStatus: http.StatusUnauthorized,
			wantHeaders: []string{`Bearer realm="wicket", error="invalid_token"`, `DPoP`},
		},
		"bearer status and description kept": {
			err: wicket.ProtectedResourceErrorsInsufficientScope, description: "more", algorithms: []string{"ES256"}, wantStatus: http.StatusForbidden,
			wantHeaders: []string{`Bearer realm="wicket", error="insufficient_scope", error_description="more"`, `DPoP algs="ES256"`},
		},
		"with a nonce": {
			err: wicket.ProtectedResourceErrorsInvalidToken, algorithms: []string{"ES256"}, nonce: "server-nonce", wantStatus: http.StatusUnauthorized,
			wantHeaders: []string{`Bearer realm="wicket", error="invalid_token"`, `DPoP algs="ES256"`},
			wantNonce:   []string{"server-nonce"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				result := NewBearerAndDPoPChallengeResult(tc.err, tc.description, tc.algorithms)
				result.Nonce = tc.nonce
				if err := result.Execute(w, r); err != nil {
					t.Errorf("Execute: %v", err)
				}
			}))
			defer server.Close()

			response, err := http.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)

			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode, tc.wantStatus)
			}
			if got := response.Header.Values("WWW-Authenticate"); !slices.Equal(got, tc.wantHeaders) {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.wantHeaders)
			}
			if got := response.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store", "no-cache", "max-age=0"}) {
				t.Fatalf("Cache-Control = %q", got)
			}
			if got := response.Header.Get("Pragma"); got != "no-cache" {
				t.Fatalf("Pragma = %q", got)
			}
			if got := response.Header.Values(wicket.DPoPNonceHeaderName); !slices.Equal(got, tc.wantNonce) {
				t.Fatalf("DPoP-Nonce = %q, want %q", got, tc.wantNonce)
			}
			if len(body) != 0 {
				t.Fatalf("body = %q", body)
			}
		})
	}
}
