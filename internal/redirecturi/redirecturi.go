// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package redirecturi holds the checks of the form of a redirect URI that the
// authorization endpoint and client registration share. Whether an address is
// registered is not decided here.
package redirecturi

import (
	"net/url"
	"slices"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
)

// alwaysRefused are the prefixes refused whatever the host configures.
var alwaysRefused = []string{"vbscript:"}

// IsAbsolute reports whether value is an absolute URI without a fragment (RFC
// 6749 section 3.1.2). An http or https URI needs a host; other schemes, such
// as the private-use ones of RFC 8252 section 7.1, do not.
func IsAbsolute(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || strings.Contains(value, "#") {
		return false
	}
	return parsed.Hostname() != "" || parsed.Scheme != "http" && parsed.Scheme != "https"
}

// HasUserInformation reports whether value is an http or https URI whose
// authority holds user information, also when that is empty (RFC 9110 section
// 4.2.4). It is false for a value that cannot be parsed.
func HasUserInformation(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.User != nil
}

// IsHttpBeyondLoopback reports whether value is an http URI with a host other
// than 127.0.0.1, [::1] and, with allowLocalhost, localhost in any case. An
// address has to be written in this form, as in RFC 8252 section 7.3. It is
// false for a value that cannot be parsed.
func IsHttpBeyondLoopback(value string, allowLocalhost bool) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" {
		return false
	}
	switch host := parsed.Hostname(); host {
	case "127.0.0.1", "::1":
		return false
	default:
		// Not EqualFold, which also matches letters outside ASCII.
		return !allowLocalhost || strings.ToLower(host) != "localhost"
	}
}

// HasForbiddenCharacter reports whether value holds an ASCII character that
// cannot stand in a URI (RFC 3986 section 2) and has to be percent-encoded: a
// control character, a space or one of "<>\^{|} and the backtick. Characters
// outside ASCII are not looked at.
func HasForbiddenCharacter(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool {
		return r <= 0x20 || r == 0x7f || strings.ContainsRune("\"<>\\^`{|}", r)
	})
}

// RefusedPrefixes returns the prefixes a redirect URI must not start with:
// those of the validation options of the host, or of the default options when
// there are none or the list has no prefix that is not empty (fail closed:
// such a list never turns the check off).
func RefusedPrefixes(options *config_options.ValidationOptions) []string {
	if options == nil || !slices.ContainsFunc(options.InvalidRedirectUriPrefixes, func(prefix string) bool { return prefix != "" }) {
		return config_options.NewValidationOptions().InvalidRedirectUriPrefixes
	}
	return options.InvalidRedirectUriPrefixes
}

// HasRefusedPrefix reports whether value starts with vbscript: or with one of
// refusedPrefixes, compared without regard to case. The value is first
// preprocessed as the WHATWG URL parser does: leading and trailing C0 controls
// and spaces (U+0000 to U+0020) are trimmed and every ASCII tab or newline is
// removed, so that " javascript:x" and "java\tscript:x" match javascript:. An
// empty prefix matches nothing.
func HasRefusedPrefix(value string, refusedPrefixes []string) bool {
	value = strings.TrimFunc(value, func(r rune) bool { return r <= 0x20 })
	value = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	matches := func(prefix string) bool {
		return prefix != "" && len(value) >= len(prefix) && strings.EqualFold(value[:len(prefix)], prefix)
	}
	return slices.ContainsFunc(alwaysRefused, matches) || slices.ContainsFunc(refusedPrefixes, matches)
}
