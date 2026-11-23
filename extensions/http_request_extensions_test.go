// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package extensions

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHasApplicationFormContentType(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		contentType string
		want        bool
	}{
		"lowercase":                 {contentType: "application/x-www-form-urlencoded", want: true},
		"mixed case":                {contentType: "Application/X-WWW-Form-Urlencoded", want: true},
		"with charset":              {contentType: "application/x-www-form-urlencoded; charset=UTF-8", want: true},
		"malformed parameter":       {contentType: "application/x-www-form-urlencoded; charset", want: true},
		"substring in a parameter":  {contentType: "text/plain; x=application/x-www-form-urlencoded", want: false},
		"substring in another type": {contentType: "application/x-www-form-urlencoded-extra", want: false},
		"empty":                     {contentType: "", want: false},
		"json":                      {contentType: "application/json", want: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodPost, "/", nil)
			if tt.contentType != "" {
				r.Header.Set("Content-Type", tt.contentType)
			}
			if got := HasApplicationFormContentType(r); got != tt.want {
				t.Fatalf("HasApplicationFormContentType(%q) = %v, want %v", tt.contentType, got, tt.want)
			}
		})
	}
}
