// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"net/http"
	"strings"

	"github.com/gonewx/wicket"
)

// AuthorizationToken reads a DPoP scheme Authorization header (RFC 9449
// section 7.1). found reports that the header names the DPoP scheme, matched
// without regard to case; malformed reports that it is not followed by one
// or more spaces and a token free of whitespace.
func AuthorizationToken(r *http.Request) (token string, found bool, malformed bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, rest, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, wicket.AuthenticationSchemesAuthorizationHeaderDPoP) {
		return "", false, false
	}
	token = strings.TrimLeft(rest, " ")
	if token == "" || strings.ContainsFunc(token, isHeaderWhitespace) {
		return "", true, true
	}
	return token, true, false
}

func isHeaderWhitespace(c rune) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

// RequestOrigin is the origin r was received on as the server sees it: https
// when it arrived over TLS, http otherwise, followed by its Host. It knows
// nothing of a proxy in front of the server.
func RequestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// EndpointUri is the URI the htu claim of a proof sent with r has to name
// when r is served under base: base without its trailing slashes followed by
// the escaped path of r, so percent-encoded octets stay as they were sent. An
// empty path counts as "/".
func EndpointUri(base string, r *http.Request) string {
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimRight(base, "/") + path
}

// BindingVerdict is how a token's proof key binding judges the scheme it was
// presented with.
type BindingVerdict int

const (
	// BindingAccepted lets the request go on: an unbound token presented as
	// a bearer token, or a bound token presented with a proof of its key.
	BindingAccepted BindingVerdict = iota
	// BindingBoundAsBearer refuses a token bound to a proof key presented
	// as a bearer token (RFC 9449 section 7.2).
	BindingBoundAsBearer
	// BindingNotBound refuses a token presented with a proof although it is
	// not bound to a proof key.
	BindingNotBound
	// BindingThumbprintMismatch refuses a proof signed with another key
	// than the one the token is bound to.
	BindingThumbprintMismatch
)

// JudgeBinding judges a token against the scheme it was presented with. proof
// is the accepted proof of a DPoP scheme request, nil for a bearer
// presentation; thumbprint and bound are what ConfirmationThumbprint read
// from the token's cnf. A cnf that could not be read is left to the caller.
func JudgeBinding(proof *Proof, thumbprint string, bound bool) BindingVerdict {
	switch {
	case proof == nil && bound:
		return BindingBoundAsBearer
	case proof == nil:
		return BindingAccepted
	case !bound:
		return BindingNotBound
	case !ThumbprintMatches(*proof, thumbprint):
		return BindingThumbprintMismatch
	default:
		return BindingAccepted
	}
}
