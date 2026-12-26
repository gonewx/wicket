// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package refusedaddr gives tests a loopback address that refuses every
// connection for as long as the test runs.
//
// Closing a listener and using its address afterwards does not give that: the
// port is free again, and a server another test starts may get it.
package refusedaddr

import (
	"net"
	"testing"
)

// New returns a loopback "host:port" address on which nothing listens and
// which no other listener can take before the test and its subtests are done.
// A connection to it is refused by the operating system, so the caller sees
// the network error of a server that is down.
//
// The port is held as the local end of an established connection: a port in
// use is not given to another listener, and one that only connects out does
// not accept connections. This needs nothing beyond package net, so it is the
// same on every platform.
func New(t testing.TB) string {
	t.Helper()

	// Like httptest, use IPv6 when IPv4 is not available.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		listener, err = net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	}
	if err != nil {
		t.Fatalf("listen for the holding connection: %v", err)
	}
	defer listener.Close()

	// The local port is left to the system to choose while connecting. Binding
	// it first would fail on a machine with many recently closed connections.
	holder, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("open the holding connection: %v", err)
	}
	t.Cleanup(func() { closeNow(holder) })

	// The other end stays open too, so that the connection does not end early.
	for {
		peer, err := listener.AcceptTCP()
		if err != nil {
			t.Fatalf("accept the holding connection: %v", err)
		}
		if peer.RemoteAddr().String() == holder.LocalAddr().String() {
			t.Cleanup(func() { closeNow(peer) })
			return holder.LocalAddr().String()
		}
		closeNow(peer)
	}
}

// closeNow closes conn without leaving its port in TIME_WAIT.
func closeNow(conn *net.TCPConn) {
	_ = conn.SetLinger(0)
	_ = conn.Close()
}
