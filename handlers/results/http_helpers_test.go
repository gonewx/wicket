// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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

// An interval of zero forbids caching. The response still varies on the origin,
// and what an outer handler set does not stay next to it.
func TestCacheIntervalOfZeroForbidsCaching(t *testing.T) {
	for _, tc := range []struct {
		seconds         int
		control, pragma string
	}{
		{0, "no-store, no-cache, max-age=0", "no-cache"},
		{60, "max-age=60", ""},
	} {
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "public")
		HttpRespSetCache(w, tc.seconds, "Origin")
		control := strings.Join(w.Header().Values("Cache-Control"), ", ")
		if control != tc.control || w.Header().Get("Pragma") != tc.pragma || w.Header().Get("Vary") != "Origin" {
			t.Errorf("%d seconds: %v", tc.seconds, w.Header())
		}
	}
}

// Without an interval, or with a negative one, the key set has no cache headers.
func TestKeySetWithoutCacheInterval(t *testing.T) {
	negative := -1
	for _, interval := range []*int{nil, &negative} {
		w := httptest.NewRecorder()
		if err := NewJsonWebKeysResult(nil, interval).Execute(w, httptest.NewRequest(http.MethodGet, "/", nil)); err != nil {
			t.Fatal(err)
		}
		if h := w.Header(); h.Get("Cache-Control") != "" || h.Get("Pragma") != "" {
			t.Errorf("%v", h)
		}
	}
}
