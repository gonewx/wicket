// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package utils

import (
	"net/http"
	"slices"
	"testing"
)

func TestAddVary(t *testing.T) {
	for name, tc := range map[string]struct{ before, after []string }{
		"none":                 {nil, []string{"Origin"}},
		"another field":        {[]string{"Accept-Encoding"}, []string{"Accept-Encoding", "Origin"}},
		"named already":        {[]string{"Accept-Encoding, origin"}, []string{"Accept-Encoding, origin"}},
		"named in a later one": {[]string{"Accept-Encoding", "Origin"}, []string{"Accept-Encoding", "Origin"}},
		"any field":            {[]string{"*"}, []string{"*"}},
		"part of a name":       {[]string{"X-Origin"}, []string{"X-Origin", "Origin"}},
	} {
		t.Run(name, func(t *testing.T) {
			header := http.Header{}
			for _, value := range tc.before {
				header.Add("Vary", value)
			}
			AddVary(header, "Origin")
			if got := header.Values("Vary"); !slices.Equal(got, tc.after) {
				t.Errorf("Vary = %q, want %q", got, tc.after)
			}
		})
	}
}
