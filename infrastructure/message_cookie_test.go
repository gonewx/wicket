// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package infrastructure

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type stubServerUrls struct {
	basePath string
}

func (s stubServerUrls) Origin() string                       { return "" }
func (s stubServerUrls) BasePath() string                     { return s.basePath }
func (s stubServerUrls) BaseUrl() string                      { return "" }
func (s stubServerUrls) GetWicketRelativeUrl(p string) string { return p }

func TestMessageCookie_cookiePath(t *testing.T) {
	cases := []struct {
		name     string
		basePath string
		expected string
	}{
		{name: "empty", basePath: "", expected: "/"},
		{name: "root", basePath: "/", expected: "/"},
		{name: "nested", basePath: "/identity/", expected: "/identity"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &MessageCookie[string]{urls: stubServerUrls{basePath: c.basePath}}
			require.Equal(t, c.expected, m.cookiePath())
		})
	}
}
