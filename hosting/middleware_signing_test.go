// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/tokens"
)

// selectingHandler selects a signing credential twice in each request and
// records which ones it got.
type selectingHandler struct {
	made int
	got  []*tokens.SigningCredentials
}

func (h *selectingHandler) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	for range 2 {
		credential, _ := signing.Select(r.Context(), h, nil, func() (*tokens.SigningCredentials, error) {
			h.made++
			return &tokens.SigningCredentials{Algorithm: "RS256"}, nil
		})
		h.got = append(h.got, credential)
	}
}

func (h *selectingHandler) Process(w http.ResponseWriter, r *http.Request) error {
	h.ServeHTTP(w, r)
	return nil
}

// A handler of the host may serve one request for hours, so it has to see
// every change of the credentials.
func TestOnlyEndpointsOfTheServerKeepTheirSigningCredential(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		endpoint bool
		want     int
	}{
		"endpoint of the server": {true, 2},
		"handler of the host":    {false, 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			selecting := &selectingHandler{}
			var router stubRouter
			next := http.Handler(selecting)
			if tc.endpoint {
				router.handler = selecting
				next = http.NotFoundHandler()
			}
			h := NewMiddleware(nil, router).Use(next)
			for range 2 {
				r := httptest.NewRequest(http.MethodPost, "/any", nil)
				h.ServeHTTP(httptest.NewRecorder(), r.WithContext(ContextWithScope(r.Context(), &parentScope{child: &closeErrScope{}})))
			}
			if len(selecting.got) != 4 || selecting.made != tc.want {
				t.Fatalf("%d selections made %d choices, want 4 and %d", len(selecting.got), selecting.made, tc.want)
			}
			if same := selecting.got[0] == selecting.got[1]; same != tc.endpoint {
				t.Errorf("the credential stays the same: %v, want %v", same, tc.endpoint)
			}
		})
	}
}
