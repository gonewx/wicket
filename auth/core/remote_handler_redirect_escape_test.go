// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

// TestEscapeRedirectPathBackslashes checks the values escapeRedirectPathBackslashes
// returns: the two existing branches encode raw backslashes in the path of a
// local or relative value (DW-582, DW-583), and a value url.Parse rejects whose
// first byte is "/" or "\" has every ASCII control byte and raw backslash before
// the first "?" percent-encoded (DW-588), and so does one whose first byte other
// than a C0 control byte or a space is "/" or "\", the bytes before it encoded
// too (DW-589).
func TestEscapeRedirectPathBackslashes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ in, want string }{
		"tab backslash":                {"/\t\\other.example", "/%09%5Cother.example"},
		"cr backslash":                 {"/\r\\other.example", "/%0D%5Cother.example"},
		"lf backslash":                 {"/\n\\other.example", "/%0A%5Cother.example"},
		"tab slash":                    {"/\t/other.example", "/%09/other.example"},
		"nul del":                      {"/\x00\x7f\\a", "/%00%7F%5Ca"},
		"leading backslash":            {"\\\t\\other.example", "%5C%09%5Cother.example"},
		"query kept":                   {"/\t\\a?x=\t\\y", "/%09%5Ca?x=\t\\y"},
		"parse failure no control":     {"//\\other.example", "//%5Cother.example"},
		"parse failure nothing to do":  {"/%zz", "/%zz"},
		"percent and non-ascii kept":   {"/\t%5C%09 é\\", "/%09%5C%09 é%5C"},
		"leading tab":                  {"\t/\\other.example", "%09/%5Cother.example"},
		"leading lf":                   {"\n/\\other.example", "%0A/%5Cother.example"},
		"leading cr":                   {"\r/\\other.example", "%0D/%5Cother.example"},
		"leading nul":                  {"\x00/\\other.example", "%00/%5Cother.example"},
		"leading space tab":            {" /\t\\other.example", "%20/%09%5Cother.example"},
		"leading mixed":                {"\t \x01\\\\other.example", "%09%20%01%5C%5Cother.example"},
		"leading tab query kept":       {"\t/\\a?x=\t", "%09/%5Ca?x=\t"},
		"leading tab letter unchanged": {"\tother\t/x", "\tother\t/x"},
		"leading tab only query":       {"\t?/\\x", "\t?/\\x"},
		"leading tab scheme unchanged": {"\thttps://a.example/\t", "\thttps://a.example/\t"},
		"scheme unchanged":             {"https://a.example/\t\\b", "https://a.example/\t\\b"},
		"local branch unchanged":       {"/./\\other.example/x", "/./%5Cother.example/x"},
		"relative branch unchanged":    {"x/../\\other.example", "x/../%5Cother.example"},
		"authority unchanged":          {"//other.example/a\\b", "//other.example/a\\b"},
		"rejected authority encoded":   {"//other.example\t/x", "//other.example%09/x"},
		"empty unchanged":              {"", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, escapeRedirectPathBackslashes(tc.in))
		})
	}
}

// whatwgView returns value as a browser reads it before parsing (WHATWG URL):
// leading and trailing C0 control bytes and spaces stripped, TAB, LF and CR
// removed.
func whatwgView(value string) string {
	value = strings.TrimFunc(value, func(r rune) bool { return r <= ' ' })
	return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(value)
}

// wireLocation returns the Location header of rec as net/http writes it on the
// wire (http.Header.Write turns CR and LF into spaces and trims white space).
func wireLocation(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var buf bytes.Buffer
	if err := (http.Header{"Location": rec.Header().Values("Location")}).Write(&buf); err != nil {
		t.Fatalf("write header: %v", err)
	}
	line, _, _ := strings.Cut(buf.String(), "\r\n")
	_, v, ok := strings.Cut(line, ": ")
	if !ok {
		return strings.TrimPrefix(line, "Location:")
	}
	return v
}

var browserScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// FuzzEscapeRedirectPathBackslashesStaysOnSite checks the class DW-582, DW-583,
// DW-588 and DW-589 each closed one case of: unless the return address itself
// names a scheme or an authority, the Location http.Redirect sends for
// escapeRedirectPathBackslashes(value), read the way a browser reads it, never
// starts with two of "/" and "\", which browsers resolve to another site.
func FuzzEscapeRedirectPathBackslashesStaysOnSite(f *testing.F) {
	for _, seed := range []string{
		"/\t\\other.example", "\t/\\other.example", " /\t\\other.example",
		"/./\\other.example", "x/../\\other.example", "///\\other.example",
		"\\\t\\other.example", "\r\n/\\other.example", "\x00\x7f//x",
		" //other.example", "\t\t//other.example", "/\t/other.example?x=\\y",
		"~/../\\other.example", "/a#\\b", "\x1f\\/x", "",
	} {
		f.Add(seed, "/signin-oidc")
		f.Add(seed, "/a/b/")
	}
	f.Fuzz(func(t *testing.T, value, requestPath string) {
		if !strings.HasPrefix(requestPath, "/") || strings.ContainsAny(requestPath, "?#") || !utf8.ValidString(requestPath) {
			return
		}
		// Addresses that name a scheme or an authority are returned unchanged
		// by design: hosts check them with utils.IsLocalUrl.
		if u, err := url.Parse(value); err == nil && (u.Scheme != "" || u.Host != "") {
			return
		}
		if strings.HasPrefix(value, "//") || browserScheme.MatchString(whatwgView(value)) {
			return
		}
		req := httptest.NewRequest(http.MethodGet, "http://as.example/", nil)
		req.URL.Path = requestPath
		rec := httptest.NewRecorder()
		http.Redirect(rec, req, escapeRedirectPathBackslashes(value), http.StatusFound)
		seen := whatwgView(wireLocation(t, rec))
		if len(seen) >= 2 && (seen[0] == '/' || seen[0] == '\\') && (seen[1] == '/' || seen[1] == '\\') {
			t.Fatalf("value %q from %q is sent as %q, which browsers read as %q (another site)",
				value, requestPath, rec.Header().Get("Location"), seen)
		}
	})
}
