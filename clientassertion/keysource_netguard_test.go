// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientassertion

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// acceptCounter counts the connections a listener accepts.
type acceptCounter struct {
	net.Listener
	accepted atomic.Int64
}

func (l *acceptCounter) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// newCountedJwksServer is a TLS server publishing body whose listener counts
// accepted connections, addressed by the name localhost.
func newCountedJwksServer(t *testing.T, body string) (*httptest.Server, *acceptCounter, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	counter := &acceptCounter{Listener: server.Listener}
	server.Listener = counter
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(counter.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return server, counter, "https://localhost:" + port + "/jwks"
}

func TestKeySourceRefusesAPrivateAddressWithTheDedicatedTransport(t *testing.T) {
	key := keyFor(t, "ES256", "a")
	_, counter, address := newCountedJwksServer(t, keySet(t, key))

	f := newFixture(Options{RefusePrivateNetworkAddresses: true})
	principal := Principal{ID: "client", JwksUri: address}
	mustReject(t, f, f.verify(principal, key.sign(t, "ES256", f.claims("client"))))
	if got := counter.accepted.Load(); got != 0 {
		t.Fatalf("the JWK Set server accepted %d connections, want 0", got)
	}
	if logs := f.logs.String(); !strings.Contains(logs, "category=refused_address") {
		t.Fatalf("no refused_address warning: %s", logs)
	}

	// Without the field the dedicated transport connects; the handshake
	// then fails on the test certificate.
	g := newFixture(Options{})
	mustReject(t, g, g.verify(principal, key.sign(t, "ES256", g.claims("client"))))
	if got := counter.accepted.Load(); got < 1 {
		t.Fatalf("the JWK Set server accepted %d connections, want at least 1", got)
	}
}

func TestKeySourceUsesTheHostTransportDespiteTheField(t *testing.T) {
	key := keyFor(t, "ES256", "a")
	server, counter, address := newCountedJwksServer(t, keySet(t, key))

	// The test certificate names example.com, not localhost.
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	f := newFixture(Options{RefusePrivateNetworkAddresses: true, HTTPClient: &http.Client{Transport: transport}})
	principal := Principal{ID: "client", JwksUri: address}
	if err := f.verify(principal, key.sign(t, "ES256", f.claims("client"))); err != nil {
		t.Fatalf("Verify with the host transport: %v", err)
	}
	if got := counter.accepted.Load(); got < 1 {
		t.Fatalf("the JWK Set server accepted %d connections, want at least 1", got)
	}
}
