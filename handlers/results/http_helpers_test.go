// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"net/http/httptest"
	"slices"
	"testing"
)

func TestCacheableResponseKeepsVaryOfAMiddleware(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Set("Vary", "Accept-Encoding")
	HttpRespSetCache(w, 60, "Origin")
	HttpRespSetCache(w, 60, "Origin")
	if got := w.Header().Values("Vary"); !slices.Equal(got, []string{"Accept-Encoding", "Origin"}) {
		t.Errorf("Vary = %q", got)
	}
}
