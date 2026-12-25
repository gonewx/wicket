// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package cibaping holds the rules a CIBA ping notification depends on. The
// backchannel authentication endpoint applies them before it accepts a request
// and the notification service before it sends one.
package cibaping

import (
	"net/url"
	"strings"
)

// maxTokenLength is the length limit of a client_notification_token (OpenID
// Connect CIBA Core 1.0, section 7.1).
const maxTokenLength = 1024

// ValidToken reports whether token is a client_notification_token: at most
// 1024 characters of the bearer token syntax of RFC 6750, section 2.1.
func ValidToken(token string) bool {
	if len(token) > maxTokenLength {
		return false
	}
	characters := strings.TrimRight(token, "=")
	return characters != "" && !strings.ContainsFunc(characters, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~+/", r))
	})
}

// ValidEndpoint reports whether endpoint is an absolute https URL, which the
// client notification endpoint has to be (CIBA Core 1.0, section 4).
func ValidEndpoint(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != ""
}
