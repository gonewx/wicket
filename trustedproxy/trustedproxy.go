// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package trustedproxy derives the origin of a request from the forwarding
// headers of a trusted reverse proxy, as declared by
// config/options.TrustedProxyOptions. It is the single source of the request
// scheme for the server origin (ServerUrls.Origin) and for the Secure flag
// of the cookies written for a request.
package trustedproxy

import (
	"net/http"
	"net/netip"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
)

const (
	headerForwarded       = "Forwarded"
	headerXForwardedProto = "X-Forwarded-Proto"
	headerXForwardedHost  = "X-Forwarded-Host"
)

// Origin derives the scheme and host of request. The forwarding
// headers declared in proxy are read only when proxy is enabled and the
// immediate peer of the request is trusted; the scheme and the host each fall
// back on their own to the request itself. request must not be nil.
func Origin(request *http.Request, proxy *config_options.TrustedProxyOptions) (string, string) {
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	host := request.Host

	headers, ok := trustedProxyHeaders(request, proxy)
	if !ok {
		return scheme, host
	}

	var forwardedProto, forwardedHost string
	if headers&(config_options.TrustedProxyHeaderForwardedProto|config_options.TrustedProxyHeaderForwardedHost) != 0 {
		forwardedProto, forwardedHost = rightmostForwarded(request.Header.Values(headerForwarded))
	}

	if value, ok := forwardedScheme(headers, forwardedProto, request); ok {
		scheme = value
	}
	if value, ok := forwardedHostValue(headers, forwardedHost, request); ok {
		host = value
	}
	return scheme, host
}

// IsHTTPS reports whether the scheme Origin derives for request is https: a
// TLS request whose trusted peer forwards http is not, a plain request whose
// trusted peer forwards https is. When proxy is nil or off, the peer is not
// trusted or no valid scheme is forwarded, it reports request.TLS != nil.
// request must not be nil.
func IsHTTPS(request *http.Request, proxy *config_options.TrustedProxyOptions) bool {
	scheme, _ := Origin(request, proxy)
	return scheme == "https"
}

func forwardedScheme(headers config_options.TrustedProxyHeaders, forwardedProto string, request *http.Request) (string, bool) {
	if headers&config_options.TrustedProxyHeaderForwardedProto != 0 {
		if value, ok := validForwardedScheme(forwardedProto); ok {
			return value, true
		}
	}
	if headers&config_options.TrustedProxyHeaderXForwardedProto != 0 {
		if value, ok := validForwardedScheme(rightmostListItem(request.Header.Values(headerXForwardedProto))); ok {
			return value, true
		}
	}
	return "", false
}

func forwardedHostValue(headers config_options.TrustedProxyHeaders, forwardedHost string, request *http.Request) (string, bool) {
	if headers&config_options.TrustedProxyHeaderForwardedHost != 0 && validForwardedHost(forwardedHost) {
		return forwardedHost, true
	}
	if headers&config_options.TrustedProxyHeaderXForwardedHost != 0 {
		if value := rightmostListItem(request.Header.Values(headerXForwardedHost)); validForwardedHost(value) {
			return value, true
		}
	}
	return "", false
}

// trustedProxyHeaders returns the declared forwarding parameters when proxy
// is enabled (headers declared and at least one valid network) and the
// immediate peer of request falls inside one of its networks.
func trustedProxyHeaders(request *http.Request, proxy *config_options.TrustedProxyOptions) (config_options.TrustedProxyHeaders, bool) {
	if proxy == nil || proxy.Headers == 0 {
		return 0, false
	}
	prefixes := trustedProxyPrefixes(proxy.Networks)
	if len(prefixes) == 0 {
		return 0, false
	}
	peer, ok := immediatePeer(request.RemoteAddr)
	if !ok {
		return 0, false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(peer) {
			return proxy.Headers, true
		}
	}
	return 0, false
}

// trustedProxyPrefixes parses the network entries, each a CIDR prefix or a
// single IP address; entries that do not parse are dropped.
func trustedProxyPrefixes(networks []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(networks))
	for _, entry := range networks {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

// immediatePeer parses the remote address of a request, as host:port or as
// a bare IP address, unmapping IPv4-mapped IPv6 addresses.
func immediatePeer(remoteAddr string) (netip.Addr, bool) {
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	if addrPort, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return addrPort.Addr().WithZone("").Unmap(), true
	}
	if addr, err := netip.ParseAddr(remoteAddr); err == nil {
		return addr.WithZone("").Unmap(), true
	}
	return netip.Addr{}, false
}

// rightmostListItem joins the header lines into one comma separated list and
// returns its rightmost non-empty item, trimmed of surrounding white space.
func rightmostListItem(lines []string) string {
	items := strings.Split(strings.Join(lines, ","), ",")
	for i := len(items) - 1; i >= 0; i-- {
		if item := strings.Trim(items[i], " \t"); item != "" {
			return item
		}
	}
	return ""
}

// validForwardedScheme accepts http or https in any case and returns it in
// lower case.
func validForwardedScheme(value string) (string, bool) {
	switch {
	case strings.EqualFold(value, "http"):
		return "http", true
	case strings.EqualFold(value, "https"):
		return "https", true
	}
	return "", false
}

// validForwardedHost accepts name[:port] and [IPv6][:port], where name is
// made of letters, digits and "-._~" only and port is one to five decimal
// digits between 1 and 65535.
func validForwardedHost(value string) bool {
	if value == "" {
		return false
	}
	var rest string
	if value[0] == '[' {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return false
		}
		literal := value[1:end]
		if strings.ContainsRune(literal, '%') {
			return false
		}
		addr, err := netip.ParseAddr(literal)
		if err != nil || !addr.Is6() {
			return false
		}
		rest = value[end+1:]
	} else {
		name := value
		if i := strings.IndexByte(value, ':'); i >= 0 {
			name, rest = value[:i], value[i:]
		}
		if name == "" {
			return false
		}
		for i := 0; i < len(name); i++ {
			if !isHostNameByte(name[i]) {
				return false
			}
		}
	}
	if rest == "" {
		return true
	}
	if rest[0] != ':' {
		return false
	}
	return validPort(rest[1:])
}

func isHostNameByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-', c == '.', c == '_', c == '~':
		return true
	}
	return false
}

func validPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

// rightmostForwarded parses the Forwarded header lines (RFC 7239 §4) as one
// list and returns the proto and host parameters of its rightmost non-empty
// element. A syntax error anywhere in the list, or a parameter repeated in
// the rightmost element, discards the header: both results are empty.
func rightmostForwarded(lines []string) (string, string) {
	if len(lines) == 0 {
		return "", ""
	}
	elements, ok := parseForwarded(strings.Join(lines, ","))
	if !ok {
		return "", ""
	}
	for i := len(elements) - 1; i >= 0; i-- {
		element := elements[i]
		if len(element) == 0 {
			continue
		}
		seen := make(map[string]bool, len(element))
		for _, pair := range element {
			if seen[pair.name] {
				return "", ""
			}
			seen[pair.name] = true
		}
		var proto, host string
		for _, pair := range element {
			switch pair.name {
			case "proto":
				proto = pair.value
			case "host":
				host = pair.value
			}
		}
		return proto, host
	}
	return "", ""
}

type forwardedPair struct {
	name  string
	value string
}

// parseForwarded parses a Forwarded field value into its elements, each a
// list of pairs with lower-cased names and unquoted values. Following the
// RFC 7239 §4 grammar, optional white space is allowed around "," only;
// empty elements and empty pairs are allowed and produce no pair.
func parseForwarded(value string) ([][]forwardedPair, bool) {
	var elements [][]forwardedPair
	i := 0
	skipSpace := func() {
		for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
			i++
		}
	}
	for {
		skipSpace()
		var element []forwardedPair
		for i < len(value) {
			if value[i] == ';' {
				i++
				continue
			}
			if value[i] == ',' || value[i] == ' ' || value[i] == '\t' {
				break
			}
			pair, next, ok := parseForwardedPair(value, i)
			if !ok {
				return nil, false
			}
			element = append(element, pair)
			i = next
			if i < len(value) && value[i] != ';' && value[i] != ',' && value[i] != ' ' && value[i] != '\t' {
				return nil, false
			}
		}
		elements = append(elements, element)
		skipSpace()
		if i >= len(value) {
			return elements, true
		}
		if value[i] != ',' {
			return nil, false
		}
		i++
	}
}

// parseForwardedPair parses the token "=" (token / quoted-string) pair
// starting at value[start] and returns it with the index after it.
func parseForwardedPair(value string, start int) (forwardedPair, int, bool) {
	i := start
	for i < len(value) && isTokenByte(value[i]) {
		i++
	}
	if i == start || i >= len(value) || value[i] != '=' {
		return forwardedPair{}, 0, false
	}
	name := strings.ToLower(value[start:i])
	i++ // '='

	if i < len(value) && value[i] == '"' {
		unquoted, next, ok := parseQuotedString(value, i)
		if !ok {
			return forwardedPair{}, 0, false
		}
		return forwardedPair{name: name, value: unquoted}, next, true
	}
	valueStart := i
	for i < len(value) && isTokenByte(value[i]) {
		i++
	}
	if i == valueStart {
		return forwardedPair{}, 0, false
	}
	return forwardedPair{name: name, value: value[valueStart:i]}, i, true
}

// parseQuotedString parses the quoted-string starting at value[start] (a
// double quote) and returns its unescaped content and the index after the
// closing quote.
func parseQuotedString(value string, start int) (string, int, bool) {
	var b strings.Builder
	for i := start + 1; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			return b.String(), i + 1, true
		case c == '\\':
			i++
			if i >= len(value) {
				return "", 0, false
			}
			escaped := value[i]
			if escaped != '\t' && (escaped < 0x20 || escaped == 0x7f) {
				return "", 0, false
			}
			b.WriteByte(escaped)
		case c == '\t' || (c >= 0x20 && c != 0x7f):
			b.WriteByte(c)
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}

func isTokenByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
