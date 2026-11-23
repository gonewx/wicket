// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMethodNotAllowedResultWritesAllowHeader(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		allowed []string
		want    string
	}{
		"one method":  {allowed: []string{http.MethodPost}, want: "POST"},
		"two methods": {allowed: []string{http.MethodGet, http.MethodPost}, want: "GET, POST"},
		"no method":   {allowed: nil, want: ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorder := httptest.NewRecorder()
			// A stale Allow value set earlier must be replaced, not appended to.
			recorder.Header().Add("Allow", "PUT")
			result := NewMethodNotAllowedResult(tt.allowed...)
			if err := result.Execute(recorder, httptest.NewRequest(http.MethodDelete, "/", nil)); err != nil {
				t.Fatalf("Execute error = %v, want nil", err)
			}
			if recorder.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405", recorder.Code)
			}
			if got := recorder.Result().Header.Values("Allow"); len(got) != 1 || got[0] != tt.want {
				t.Fatalf("Allow = %q, want [%q]", got, tt.want)
			}
			if recorder.Body.Len() != 0 {
				t.Fatalf("body = %q, want empty", recorder.Body.String())
			}
		})
	}
}
