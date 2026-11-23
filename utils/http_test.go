// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package utils

import "testing"

func TestIsLocalUrl(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		// root and ordinary local paths: only the two bytes after the leading
		// "/" are restricted.
		{"/", true},
		{"/a", true},
		{"/a//b", true},
		{"/a?x=//y", true},
		{"/a\\b", true},
		{"/%09/evil", true},
		{"/connect/authorize/callback?client_id=c", true},
		// tilde local paths
		{"~/", true},
		{"~/a", true},
		// protocol relative and backslash
		{"//evil", false},
		{"//evil.example/connect/authorize/callback", false},
		{"/\\evil", false},
		// control characters anywhere
		{"/\t/evil", false},
		{"/a\nb", false},
		{"/a\rb", false},
		{"/a\x00", false},
		{"/a\x7f", false},
		{"~/a\tb", false},
		// tilde protocol relative
		{"~//evil", false},
		{"~/\\evil", false},
		// not local
		{"", false},
		{"~", false},
		{"~a", false},
		{"a", false},
		{"\\\\evil", false},
		// no trimming: leading white space is not local
		{" //evil", false},
		{"\t//evil", false},
		{"https://x", false},
	}
	for _, tc := range cases {
		if got := IsLocalUrl(tc.value); got != tc.want {
			t.Errorf("IsLocalUrl(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}
