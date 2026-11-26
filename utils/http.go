// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package utils

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/gonewx/wicket/claims"
)

func RemoveTrailingSlash(value string) string {
	return strings.TrimRight(value, "/")
}

func EnsureTrailingSlash(value string) string {
	if value == "" || strings.HasSuffix(value, "/") {
		return value
	}
	return value + "/"
}

func EnsureLeadingSlash(value string) string {
	if value == "" || strings.HasPrefix(value, "/") {
		return value
	}
	return "/" + value
}

func CleanUrlPath(value string) string {
	if value == "" {
		return ""
	}
	return "/" + strings.Trim(value, "/")
}

// IsLocalUrl reports whether value is a local (same-origin) URL, with the
// semantics of ASP.NET Core's Url.IsLocalUrl. It is true only when value
// contains no ASCII control character (a byte below 0x20 or 0x7F) and either
// is "/", starts with "/" followed by a byte other than "/" or "\", or starts
// with "~/" whose next byte, if any, is neither "/" nor "\". So "//host",
// "/\host", "~//host", "~/\host" and values holding a TAB, CR or LF, such
// as "/<TAB>/host" (which browsers strip and so resolve to another origin),
// are not local. The empty string is not local. No percent-decoding is done:
// "/%09/x" is a same-origin path. Unlike ASP.NET Core's char.IsControl, the
// control check is limited to ASCII control bytes (C1 characters U+0080 to
// U+009F are not rejected), and the value is not trimmed: its first byte must
// be "/" or "~".
//
// A value that passes this check is not necessarily safe to hand to
// http.Redirect as is: http.Redirect removes dot segments, so a local
// "/./\host" or "~/../\host" may be sent as "/\host", which browsers resolve
// to another site. Before redirecting, replace every raw backslash before the
// first "?" with "%5C".
func IsLocalUrl(value string) bool {
	if value == "" || containsControlChar(value) {
		return false
	}
	if value[0] == '/' {
		return len(value) == 1 || (value[1] != '/' && value[1] != '\\')
	}
	if len(value) >= 2 && value[0] == '~' && value[1] == '/' {
		return len(value) == 2 || (value[2] != '/' && value[2] != '\\')
	}
	return false
}

// containsControlChar reports whether value holds an ASCII control byte
// (below 0x20, or 0x7F). Multi-byte UTF-8 sequences never contain such bytes.
func containsControlChar(value string) bool {
	for i := 0; i < len(value); i++ {
		if b := value[i]; b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func IsUri(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme != "" && u.Host != ""
}

func AddQuery(uri string, key string, value string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func AddQueryString(uri string, values any) string {
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	q := u.Query()
	for key, vals := range normalizeValues(values) {
		for _, value := range vals {
			q.Add(key, value)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func AddHashFragment(uri string, values any) string {
	encoded := normalizeValues(values).Encode()
	if encoded == "" {
		return uri
	}
	if strings.Contains(uri, "#") {
		return uri + "&" + encoded
	}
	return uri + "#" + encoded
}

func normalizeValues(values any) url.Values {
	switch v := values.(type) {
	case url.Values:
		return v
	case string:
		parsed, err := url.ParseQuery(v)
		if err != nil {
			return url.Values{}
		}
		return parsed
	default:
		return url.Values{}
	}
}

func GetAbsoluteUrl(baseURL string, local string) string {
	if IsUri(local) {
		return local
	}
	return EnsureTrailingSlash(RemoveTrailingSlash(baseURL)) + strings.TrimLeft(local, "/")
}

func ParseScopesString(value string) []string {
	return Where(strings.Fields(value), func(scope string) bool { return scope != "" })
}

func AreValidResourceGapFormat(values []string) bool {
	for _, value := range values {
		if !IsValidResourceGapFormat(value) {
			return false
		}
	}
	return true
}

func IsValidResourceGapFormat(value string) bool {
	if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() {
		return false
	}
	return parsed.Fragment == ""
}

func ToClaimsMap(items []*claims.Claim) map[string]any {
	out := make(map[string]any, len(items))
	for _, claim := range items {
		if claim != nil {
			out[claim.Type] = claim.Value
		}
	}
	return out
}

func AppBasePath() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return filepath.Clean(wd)
}
