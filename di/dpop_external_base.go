// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"net/url"
	"strings"
)

// SetDPoPExternalBaseUrl declares the trusted external base URL clients
// reach the authorization server on, for the htu claim of DPoP proofs (RFC
// 9449 section 4.3). While DPoP is enabled, the token, pushed authorization
// request and userinfo endpoints then expect htu to name base, without its
// trailing slashes, followed by the escaped path of the request, instead of
// the URL derived from the TLS state and Host of the request. It serves a
// deployment behind a proxy that terminates TLS (https://as.example forwarded
// to the server as http://internal).
//
// A path in base is only added to the expected htu. It does not make the server
// work under a path prefix: the addresses in discovery and the redirects to the
// login page do not get the prefix.
//
// The base applies to every request, the mutual TLS alias routes included
// (base followed by the alias path); an alias on its own host
// (MutualTls.DomainName) is then expected under base as well. Issuer,
// discovery and server nonces are not affected.
//
// Surrounding white space is removed and an empty value leaves the base
// unset. Any other value has to be an absolute http or https URL with a host
// and no user information, query or fragment; it may carry a path prefix.
// Any other value panics, as does a call after Freeze. A repeated call
// replaces the base.
func (c *ServerConfig) SetDPoPExternalBaseUrl(base string) {
	c.mustBeMutable("SetDPoPExternalBaseUrl")
	value := strings.TrimSpace(base)
	if value != "" && !validDPoPExternalBaseUrl(value) {
		panic(fmt.Sprintf("SetDPoPExternalBaseUrl: %q is not an absolute http or https URL without user information, query or fragment", base))
	}
	c.dpopExternalBaseUrl = strings.TrimRight(value, "/")
}

// DPoPExternalBaseUrl returns the declared trusted external base URL without
// its trailing slashes, or "" while none was declared.
func (c *ServerConfig) DPoPExternalBaseUrl() string {
	if c == nil {
		return ""
	}
	return c.dpopExternalBaseUrl
}

func validDPoPExternalBaseUrl(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" || parsed.User != nil {
		return false
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(value, "?#") {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	return scheme == "http" || scheme == "https"
}
