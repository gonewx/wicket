// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refusedaddr

import (
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// connectionRefused reports whether err is the refusal of the operating
// system. On Windows syscall.ECONNREFUSED is a made-up value, and connections
// fail with WSAECONNREFUSED.
func connectionRefused(err error) bool {
	const wsaECONNREFUSED = syscall.Errno(10061)
	if runtime.GOOS == "windows" {
		return errors.Is(err, wsaECONNREFUSED)
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func requireRefused(t *testing.T, address string) {
	t.Helper()

	conn, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("%s accepted a connection", address)
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "dial" || op.Timeout() || !connectionRefused(err) {
		t.Fatalf("dial %s: %v, want a refused connection", address, err)
	}
}

func TestAddressRefusesConnections(t *testing.T) {
	t.Parallel()

	address := New(t)
	for range 3 {
		requireRefused(t, address)
	}
}

func TestAddressCannotBeListenedOn(t *testing.T) {
	t.Parallel()

	address := New(t)
	if listener, err := net.Listen("tcp", address); err == nil {
		_ = listener.Close()
		t.Fatalf("another listener got %s", address)
	}
	requireRefused(t, address)
}

func TestAddressIsNotGivenToOtherListeners(t *testing.T) {
	t.Parallel()

	held := map[string]bool{}
	for range 20 {
		held[New(t)] = true
	}
	for range 2000 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().String()
		_ = listener.Close()
		if held[address] {
			t.Fatalf("a listener got the held address %s", address)
		}
	}
	for address := range held {
		requireRefused(t, address)
	}
}
