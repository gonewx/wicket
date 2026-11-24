// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

// TrustedProxyHeaders is a set of forwarding parameters the server takes
// from a trusted reverse proxy. Each parameter is authorized on its own: a
// parameter not in the set is never read, even when the request carries it.
type TrustedProxyHeaders uint8

const (
	// TrustedProxyHeaderXForwardedProto takes the request scheme from the
	// X-Forwarded-Proto header.
	TrustedProxyHeaderXForwardedProto TrustedProxyHeaders = 1 << iota
	// TrustedProxyHeaderXForwardedHost takes the request host from the
	// X-Forwarded-Host header.
	TrustedProxyHeaderXForwardedHost
	// TrustedProxyHeaderForwardedProto takes the request scheme from the
	// proto parameter of the Forwarded header (RFC 7239). It is consulted
	// before X-Forwarded-Proto when both are declared.
	TrustedProxyHeaderForwardedProto
	// TrustedProxyHeaderForwardedHost takes the request host from the host
	// parameter of the Forwarded header (RFC 7239). It is consulted before
	// X-Forwarded-Host when both are declared.
	TrustedProxyHeaderForwardedHost
)

// TrustedProxyOptions declares the reverse proxies whose forwarding headers
// the server believes when it derives its own origin (the issuer when no
// IssuerUri is configured, the discovery endpoint addresses and the absolute
// "~/" redirects). The same derived scheme also decides the Secure flag of
// the message cookies, and of the cookies built with the SameAsRequest secure
// policy on requests passed through hosting.ScopeMiddleware: a request is
// secure when its derived scheme is https, so a TLS request whose trusted
// peer forwards http is not. On requests passed through
// hosting.ScopeMiddleware the derived origin also builds the callback
// (redirect) URI of the remote authentication schemes: the redirect_uri sent
// to the identity provider and the absolute AccessDenied redirect.
//
// It is off by default. Forwarding headers are read only when Headers is not
// empty, at least one entry of Networks is valid, and the immediate peer of
// the request (its RemoteAddr) falls inside one of Networks; otherwise the
// origin comes from the request itself, exactly as without this option.
//
// Only the rightmost value of each header is taken, which is the one the
// trusted immediate peer wrote: anything to its left may come from the
// client. A multi-hop deployment should make its last hop overwrite the
// headers rather than append to them. Values that are not a valid scheme
// (http or https) or host ([name or bracketed IPv6][:port]) are ignored.
type TrustedProxyOptions struct {
	// Networks lists the immediate peers that are trusted, each as a CIDR
	// prefix ("10.0.0.0/8", "fd00::/8") or a single IP address (taken as a
	// /32 or /128). Surrounding white space is ignored; an entry that does
	// not parse is ignored and trusts nothing. Trusting every peer must be
	// spelled out as "0.0.0.0/0" and "::/0", which lets any client that
	// reaches the server directly choose the origin it reports, so it is
	// safe only when the server is reachable through the proxy alone.
	Networks []string
	// Headers is the set of forwarding parameters taken from a trusted peer.
	// Zero, the default, reads none of them.
	Headers TrustedProxyHeaders
}

// NewTrustedProxyOptions returns the default trusted proxy options: no
// network and no header, so forwarding headers are never read.
func NewTrustedProxyOptions() *TrustedProxyOptions {
	return &TrustedProxyOptions{}
}
