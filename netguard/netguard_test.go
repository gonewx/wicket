// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// zonedRefused and zonedAllowed are IPv6 addresses with a zone, one or more of
// every kind.
var (
	zonedRefused = []string{
		"::%eth0", "::1%eth0", "::1%1", "fe80::1%eth0", "fd00::1%eth0", "fec0::1%eth0", "ff02::1%eth0",
		// The IPv4 address inside decides, or the whole range is refused.
		"::ffff:127.0.0.1%eth0", "::ffff:10.0.0.1%eth0", "::ffff:100.64.0.1%eth0",
		"64:ff9b::7f00:1%eth0", "64:ff9b::a00:1%eth0", "64:ff9b::6440:1%eth0",
		"::ffff:0:127.0.0.1%eth0", "::ffff:0:10.0.0.1%eth0", "::ffff:0:100.64.0.1%eth0",
		"64:ff9b:1::1%eth0", "::5db8:d822%eth0", "2002:5db8:d822::%eth0", "2001::1%eth0",
	}
	zonedAllowed = []string{
		"2001:db8::1%eth0", "2606:4700::1111%eth0", "::ffff:93.184.216.34%eth0", "64:ff9b::5db8:d822%eth0",
		"::ffff:0:93.184.216.34%eth0", "::ffff:1:0:0%eth0",
	}
)

func TestIsRefusedAddr(t *testing.T) {
	refused := []string{
		// Loopback.
		"127.0.0.0", "127.0.0.1", "127.255.255.255", "::1",
		// RFC 1918.
		"10.0.0.0", "10.255.255.255",
		"172.16.0.0", "172.31.255.255",
		"192.168.0.0", "192.168.255.255",
		// Unique local.
		"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		// Link-local unicast.
		"169.254.0.0", "169.254.169.254", "169.254.255.255", "fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		// Link-local and other multicast.
		"224.0.0.0", "224.0.0.255", "239.255.255.255", "ff02::1", "ff01::1", "ff0e::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		// A platform service at a public address, alone and embedded.
		"168.63.129.16", "::ffff:168.63.129.16", "64:ff9b::a83f:8110",
		// Unspecified and this network.
		"0.0.0.0", "0.255.255.255", "::",
		// Shared address space.
		"100.64.0.0", "100.127.255.255",
		// IPv4-mapped IPv6.
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1",
		// IETF protocol assignments, benchmarking, reserved and broadcast.
		"192.0.0.0", "192.0.0.255", "198.18.0.0", "198.19.255.255", "240.0.0.0", "255.255.255.255",
		// Site-local.
		"fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		// NAT64 judged by the embedded IPv4 address.
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
		// IPv4-translated, judged by the embedded IPv4 address.
		"::ffff:0:0:0", "::ffff:0:127.0.0.1", "::ffff:0:10.0.0.1", "::ffff:0:172.16.0.1", "::ffff:0:192.168.0.1",
		"::ffff:0:169.254.169.254", "::ffff:0:168.63.129.16", "::ffff:0:100.64.0.1", "::ffff:0:ffff:ffff",
		// Local-use translation, IPv4-compatible, 6to4 and Teredo, whole.
		"64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
		"::7f00:1", "::5db8:d822", "::ffff",
		"2002::", "2002:7f00:1::", "2002:5db8:d822::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	allowed := []string{
		"1.0.0.0", "9.255.255.255", "11.0.0.0",
		"126.255.255.255", "128.0.0.0",
		"172.15.255.255", "172.32.0.0",
		"168.63.129.15", "168.63.129.17", "::ffff:168.63.129.15", "::ffff:168.63.129.17", "64:ff9b::a83f:810f", "64:ff9b::a83f:8111",
		"192.167.255.255", "192.169.0.0",
		"169.253.255.255", "169.255.0.0",
		"100.63.255.255", "100.128.0.0",
		"223.255.255.255", "93.184.216.34", "8.8.8.8",
		"fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::",
		"2001:db8::1", "2606:4700::1111",
		"::ffff:93.184.216.34",
		"191.255.255.255", "192.0.1.0", "198.17.255.255", "198.20.0.0",
		"::ffff:0:93.184.216.34", "::ffff:0:168.63.129.15", "::ffff:0:168.63.129.17", "::fffe:ffff:ffff:ffff", "::ffff:1:0:0",
		"64:ff9b::5db8:d822", "64:ff9b::1:0:0", "64:ff9b:2::", "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff",
		"::1:0:0", "2001:1::", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::", "2001:ffff::",
	}
	for _, text := range refused {
		if !IsRefusedAddr(netip.MustParseAddr(text)) {
			t.Errorf("IsRefusedAddr(%s) = false, want true", text)
		}
	}
	for _, text := range allowed {
		if IsRefusedAddr(netip.MustParseAddr(text)) {
			t.Errorf("IsRefusedAddr(%s) = true, want false", text)
		}
	}
	if !IsRefusedAddr(netip.Addr{}) {
		t.Errorf("the zero address is not refused")
	}
}

// TestIsRefusedAddrIgnoresTheZone: a zone names an interface of this machine
// and says nothing about the range of the address.
func TestIsRefusedAddrIgnoresTheZone(t *testing.T) {
	for _, text := range zonedRefused {
		addr := netip.MustParseAddr(text)
		if !IsRefusedAddr(addr.WithZone("")) {
			t.Fatalf("%s is not refused without its zone", text)
		}
		if !IsRefusedAddr(addr) {
			t.Errorf("IsRefusedAddr(%s) = false, want true", text)
		}
	}
	for _, text := range zonedAllowed {
		if IsRefusedAddr(netip.MustParseAddr(text)) {
			t.Errorf("IsRefusedAddr(%s) = true, want false", text)
		}
	}
}

// TestControlIgnoresTheZone: the dialer passes the zone on to Control.
func TestControlIgnoresTheZone(t *testing.T) {
	for _, text := range zonedRefused {
		if err := Control("tcp6", net.JoinHostPort(text, "443"), nil); !errors.Is(err, ErrRefusedAddress) {
			t.Errorf("Control(%s) = %v, want ErrRefusedAddress", text, err)
		}
	}
	for _, text := range zonedAllowed {
		if err := Control("tcp6", net.JoinHostPort(text, "443"), nil); err != nil {
			t.Errorf("Control(%s) = %v, want nil", text, err)
		}
	}
}

func TestIsRefusedHostLiteral(t *testing.T) {
	refused := []string{
		"", ".", "127.0.0.1", "127.0.0.1.", "10.1.2.3", "[::1]", "::1", "[fe80::1%en0]", "fe80::1%en0",
		"169.254.169.254", "[::ffff:10.0.0.1]", "0.0.0.0", "168.63.129.16", "[::ffff:a83f:8110]", "[64:ff9b::168.63.129.16]",
		"[::ffff:0:127.0.0.1]", "[::ffff:0:a9fe:a9fe]", "::ffff:0:10.0.0.1%en0", "[::ffff:0:168.63.129.16]", "[::ffff:0:100.64.0.1]",
		"2130706433", "0x7f.1", "0x7F000001", "0x", "127.1", "010.0.0.1", "1.2.3", "app.example.123", "app.0x1f",
		"93.184.216.034",
	}
	allowed := []string{
		"app.example", "app.example.", "localhost", "internal", "93.184.216.34", "168.63.129.15", "168.63.129.17", "[2001:db8::1]",
		"[::ffff:0:93.184.216.34]", "[::ffff:1:0:0]",
		"0xapp.example", "app.0xg", "app.123x", "1x.example",
	}
	for _, host := range refused {
		if !IsRefusedHostLiteral(host) {
			t.Errorf("IsRefusedHostLiteral(%q) = false, want true", host)
		}
	}
	for _, host := range allowed {
		if IsRefusedHostLiteral(host) {
			t.Errorf("IsRefusedHostLiteral(%q) = true, want false", host)
		}
	}
}

func TestControl(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:10.0.0.1]:443", "169.254.169.254:80", "168.63.129.16:80", "[::ffff:168.63.129.16]:80", "localhost:443", "garbage"} {
		err := Control("tcp", address, nil)
		if !errors.Is(err, ErrRefusedAddress) {
			t.Errorf("Control(%s) = %v, want ErrRefusedAddress", address, err)
		}
	}
	for _, address := range []string{"93.184.216.34:443", "168.63.129.15:80", "168.63.129.17:80", "[2001:db8::1]:443"} {
		if err := Control("tcp", address, nil); err != nil {
			t.Errorf("Control(%s) = %v, want nil", address, err)
		}
	}
}

// countingListener counts the connections it accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func newCountingServer(t *testing.T) (*httptest.Server, *countingListener) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	listener := &countingListener{Listener: server.Listener}
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server, listener
}

func TestTransportRefusesANameResolvingToLoopback(t *testing.T) {
	server, listener := newCountingServer(t)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: NewTransport(), Timeout: 5 * time.Second}
	response, err := client.Get("http://localhost:" + port + "/")
	if err == nil {
		_ = response.Body.Close()
		t.Fatalf("the request was sent")
	}
	if !errors.Is(err, ErrRefusedAddress) {
		t.Fatalf("error = %v, want ErrRefusedAddress", err)
	}
	if got := listener.accepted.Load(); got != 0 {
		t.Fatalf("the listener accepted %d connections, want 0", got)
	}

	// The same request without the filter reaches the listener, so the
	// refusal above is the filter's.
	plain := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	response, err = plain.Get("http://localhost:" + port + "/")
	if err != nil {
		t.Fatalf("unfiltered request: %v", err)
	}
	_ = response.Body.Close()
	if got := listener.accepted.Load(); got < 1 {
		t.Fatalf("the listener accepted %d connections, want at least 1", got)
	}
}

func TestDialContextRefusesLoopback(t *testing.T) {
	_, listener := newCountingServer(t)
	address := listener.Addr().(*net.TCPAddr)
	conn, err := DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(address.Port)))
	if err == nil {
		_ = conn.Close()
		t.Fatalf("the connection was made")
	}
	if !errors.Is(err, ErrRefusedAddress) {
		t.Fatalf("error = %v, want ErrRefusedAddress", err)
	}
	if got := listener.accepted.Load(); got != 0 {
		t.Fatalf("the listener accepted %d connections, want 0", got)
	}
}

func TestNewTransportUsesNoProxy(t *testing.T) {
	if NewTransport().Proxy != nil {
		t.Fatalf("the transport uses a proxy")
	}
}
