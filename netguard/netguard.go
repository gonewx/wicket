// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package netguard refuses outbound connections to addresses inside private,
// loopback, link-local and other non-public networks, and to a public address
// that serves a cloud platform internally. It is what keeps an
// address a third party registered, such as a JWK Set or back-channel logout
// URI, from making the server reach into its own network (server-side
// request forgery).
//
// The package offers one address classification and the two places it is
// applied: a literal check of a URI host at registration time, and a dialer
// whose Control function checks the address a connection is actually made
// to, after name resolution, so a name that resolves to a refused address
// (including a DNS rebinding) is refused too. NewTransport builds an HTTP
// transport over that dialer; a host may use it, or DialContext, to wrap an
// HTTP client of its own.
//
// The package depends on the standard library only.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ErrRefusedAddress reports a connection refused because its address lies in
// a refused range, or because the address could not be read as an IP address.
var ErrRefusedAddress = errors.New("netguard: connection to a non-public address refused")

// refusedPrefixes are the refused ranges the netip predicates do not cover.
var refusedPrefixes = []netip.Prefix{
	// "This network", RFC 1122 section 3.2.1.3.
	netip.MustParsePrefix("0.0.0.0/8"),
	// Shared address space, RFC 6598.
	netip.MustParsePrefix("100.64.0.0/10"),
	// IETF protocol assignments, RFC 6890.
	netip.MustParsePrefix("192.0.0.0/24"),
	// Benchmarking, RFC 2544.
	netip.MustParsePrefix("198.18.0.0/15"),
	// Reserved, RFC 1112, with the limited broadcast address.
	netip.MustParsePrefix("240.0.0.0/4"),
	// Platform services of Microsoft Azure (agent, DNS, DHCP and health
	// probes), a public address virtual machines there can reach.
	// https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16
	netip.MustParsePrefix("168.63.129.16/32"),
	// Deprecated site-local, RFC 3879.
	netip.MustParsePrefix("fec0::/10"),
	// Local-use IPv4/IPv6 translation, RFC 8215.
	netip.MustParsePrefix("64:ff9b:1::/48"),
	// IPv4-compatible IPv6, RFC 4291 section 2.5.5.1.
	netip.MustParsePrefix("::/96"),
	// 6to4, RFC 3056.
	netip.MustParsePrefix("2002::/16"),
	// Teredo, RFC 4380.
	netip.MustParsePrefix("2001::/32"),
}

// embeddingPrefixes are the ranges in which an address is judged by the IPv4
// address in its last 32 bits.
var embeddingPrefixes = []netip.Prefix{
	// The well-known NAT64 prefix, RFC 6052.
	netip.MustParsePrefix("64:ff9b::/96"),
	// IPv4-translated, RFC 2765 section 2.1.
	netip.MustParsePrefix("::ffff:0:0:0/96"),
}

// IsRefusedAddr reports whether addr lies in a range outbound connections must
// not reach: loopback, private (RFC 1918 and fc00::/7), link-local unicast
// and multicast (169.254.169.254 among them), unspecified, 0.0.0.0/8,
// 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4 (with
// 255.255.255.255), multicast, fec0::/10, the single public address
// 168.63.129.16, at which Microsoft Azure offers platform services to its
// virtual machines, and the IPv6 forms that embed or translate to an IPv4
// address: ::/96 (IPv4-compatible), 2002::/16 (6to4), 2001::/32 (Teredo) and
// 64:ff9b:1::/48 are refused whole. An IPv4-mapped IPv6 address, an address in
// the NAT64 prefix 64:ff9b::/96 and an IPv4-translated one in ::ffff:0:0:0/96
// is judged by the IPv4 address it carries. The zone of an IPv6 address makes no
// difference. An invalid addr is refused.
//
// NAT64 with a prefix chosen by the operator, and 6rd, cannot be recognised.
// Where a network has such a prefix, restrict it at the network level.
func IsRefusedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// A prefix never contains an address with a zone, so the zone goes first.
	addr = addr.Unmap().WithZone("")
	for _, prefix := range embeddingPrefixes {
		if prefix.Contains(addr) {
			raw := addr.As16()
			return IsRefusedAddr(netip.AddrFrom4([4]byte(raw[12:16])))
		}
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range refusedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsRefusedHostLiteral reports whether host, the host of a URI, is a literal
// address outbound connections must not reach, or a non-canonical numeric
// IPv4 form. The IPv6 brackets, a zone and one trailing dot are removed
// first. A host whose last label is all ASCII decimal digits, or 0x followed
// by ASCII hexadecimal digits, is refused unless it is a canonical dotted
// IPv4 address of a public network, so 2130706433, 0x7f.1 and 127.1 are
// refused. Labels with other characters, such as fullwidth digits, are not
// recognised as numeric here. An empty host is refused. A name,
// localhost included, is not refused here: names are judged where the
// connection is made, see Control.
func IsRefusedHostLiteral(host string) bool {
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return IsRefusedAddr(addr)
	}
	label := host
	if dot := strings.LastIndexByte(host, '.'); dot >= 0 {
		label = host[dot+1:]
	}
	return isNumericLabel(label)
}

// isNumericLabel reports whether label is all ASCII decimal digits, or 0x
// (or 0X) followed by ASCII hexadecimal digits only, the ASCII forms the
// WHATWG URL host parser reads as a number.
func isNumericLabel(label string) bool {
	if label == "" {
		return false
	}
	digits, base := label, "0123456789"
	if len(label) >= 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X') {
		digits, base = label[2:], "0123456789abcdefABCDEF"
	}
	for _, r := range digits {
		if !strings.ContainsRune(base, r) {
			return false
		}
	}
	return true
}

// Control is a net.Dialer Control function that refuses a connection whose
// address, the resolved ip:port the connection is about to be made to, is
// refused by IsRefusedAddr. An address that is not an IP address is refused.
// The error wraps ErrRefusedAddress.
func Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrRefusedAddress, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || IsRefusedAddr(addr) {
		return fmt.Errorf("%w: %s", ErrRefusedAddress, host)
	}
	return nil
}

// NewDialer returns a dialer with the timeouts of http.DefaultTransport whose
// Control function is Control.
func NewDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   Control,
	}
}

var defaultDialer = NewDialer()

// DialContext dials like net.Dialer.DialContext and refuses a connection to a
// refused address, see Control. It can be used as the DialContext of an
// http.Transport.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return defaultDialer.DialContext(ctx, network, address)
}

// NewTransport returns an HTTP transport with the parameters of the standard
// library's default transport that dials through DialContext and uses no
// proxy: through a proxy only the proxy's address would be checked, so the
// proxy settings of the environment are not applied.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
