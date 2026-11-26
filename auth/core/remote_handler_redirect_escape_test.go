// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestEscapeRedirectPathBackslashes checks the values escapeRedirectPathBackslashes
// returns: the two existing branches encode raw backslashes in the path of a
// local or relative value (DW-582, DW-583), and a value url.Parse rejects whose
// first byte is "/" or "\" has every ASCII control byte and raw backslash before
// the first "?" percent-encoded (DW-588).
func TestEscapeRedirectPathBackslashes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ in, want string }{
		"tab backslash":               {"/\t\\other.example", "/%09%5Cother.example"},
		"cr backslash":                {"/\r\\other.example", "/%0D%5Cother.example"},
		"lf backslash":                {"/\n\\other.example", "/%0A%5Cother.example"},
		"tab slash":                   {"/\t/other.example", "/%09/other.example"},
		"nul del":                     {"/\x00\x7f\\a", "/%00%7F%5Ca"},
		"leading backslash":           {"\\\t\\other.example", "%5C%09%5Cother.example"},
		"query kept":                  {"/\t\\a?x=\t\\y", "/%09%5Ca?x=\t\\y"},
		"parse failure no control":    {"//\\other.example", "//%5Cother.example"},
		"parse failure nothing to do": {"/%zz", "/%zz"},
		"percent and non-ascii kept":  {"/\t%5C%09 é\\", "/%09%5C%09 é%5C"},
		"leading tab unchanged":       {"\t/\\other.example", "\t/\\other.example"},
		"scheme unchanged":            {"https://a.example/\t\\b", "https://a.example/\t\\b"},
		"local branch unchanged":      {"/./\\other.example/x", "/./%5Cother.example/x"},
		"relative branch unchanged":   {"x/../\\other.example", "x/../%5Cother.example"},
		"authority unchanged":         {"//other.example/a\\b", "//other.example/a\\b"},
		"rejected authority encoded":  {"//other.example\t/x", "//other.example%09/x"},
		"empty unchanged":             {"", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, escapeRedirectPathBackslashes(tc.in))
		})
	}
}
