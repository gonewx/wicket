// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// silentTransport never answers and counts what it was asked.
type silentTransport struct{ calls atomic.Int64 }

func (s *silentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls.Add(1)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func clientNamed(id string) *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = id
	return client
}

// newLimitedFetcher returns a fetcher with places of its own that ends its
// fetches with ctx.
func newLimitedFetcher(ctx context.Context, transport http.RoundTripper, logs io.Writer) *JwtRequestUriHttpClient {
	fetcher := NewJwtRequestUriHttpClient(&http.Client{Transport: transport}, config_options.NewWicketOptions())
	fetcher.fetches = &fetchLimiter{}
	fetcher.SetRequestContext(func() context.Context { return ctx })
	fetcher.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
	return fetcher
}

func TestJwtRequestUriFetchEndsAfterTenSeconds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, err := newLimitedFetcher(t.Context(), &silentTransport{}, io.Discard).GetJwt("https://rp.example/request.jwt?token=value", nil)
		if err == nil || !strings.HasPrefix(err.Error(), "timeout ") || strings.Contains(err.Error(), "value") {
			t.Fatalf("err = %v", err)
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Fatalf("gave up after %v", d)
		}
	})
}

func TestJwtRequestUriFetchesUnderWayAreLimited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		transport := &silentTransport{}
		var logs bytes.Buffer
		fetcher := newLimitedFetcher(ctx, transport, &logs)
		start := func(client string, n int) {
			for range n {
				go func() { _, _ = fetcher.GetJwt("https://rp.example/request.jwt", clientNamed(client)) }()
			}
			synctest.Wait()
		}
		refused := func(client string) {
			t.Helper()
			before, now := transport.calls.Load(), time.Now()
			object, err := fetcher.GetJwt("https://rp.example/request.jwt", clientNamed(client))
			if object != "" || err != nil || transport.calls.Load() != before || !time.Now().Equal(now) {
				t.Fatalf("%s: object %q, err %v, %d fetches, after %v", client, object, err, transport.calls.Load()-before, time.Since(now))
			}
		}
		warnings := func() int { return strings.Count(logs.String(), "level=WARN") }

		start("a", 16)
		refused("a")
		// Another client still has its places.
		start("b", 16)
		if n := transport.calls.Load(); n != 32 {
			t.Fatalf("%d fetches, want 32", n)
		}
		start("c", 16)
		start("d", 16)
		// All places of the process are taken.
		for range 1000 {
			refused("e")
		}
		if n := transport.calls.Load(); n != 64 {
			t.Fatalf("%d fetches, want 64", n)
		}
		if warnings() != 1 || !strings.Contains(logs.String(), "clientId=a refused=1") {
			t.Fatalf("logs: %s", logs.String())
		}

		cancel()
		synctest.Wait()
		if fetcher.fetches.total != 0 || len(fetcher.fetches.byClient) != 0 {
			t.Fatalf("places still taken: %+v", fetcher.fetches)
		}

		// A minute later the refusals in between are reported.
		time.Sleep(time.Minute)
		ctx2, cancel2 := context.WithCancel(t.Context())
		defer cancel2()
		fetcher.SetRequestContext(func() context.Context { return ctx2 })
		start("a", 16)
		refused("a")
		if warnings() != 2 || !strings.Contains(logs.String(), "clientId=a refused=1001") {
			t.Fatalf("logs: %s", logs.String())
		}
		cancel2()
		synctest.Wait()
	})
}

// silentDialer hands out connections that never finish, or never exist, and
// counts them.
type silentDialer struct {
	connects bool
	dials    atomic.Int64
	open     atomic.Int64
}

type countedConn struct {
	net.Conn
	open   *atomic.Int64
	closed atomic.Bool
}

func (c *countedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.open.Add(-1)
	}
	return c.Conn.Close()
}

func (d *silentDialer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	d.dials.Add(1)
	d.open.Add(1)
	if !d.connects {
		<-ctx.Done()
		d.open.Add(-1)
		return nil, ctx.Err()
	}
	near, far := net.Pipe()
	go func() {
		// Reads the TLS client hello and never answers.
		_, _ = io.Copy(io.Discard, far)
		_ = far.Close()
	}()
	return &countedConn{Conn: near, open: &d.open}, nil
}

// TestJwtRequestUriConnectionsEndWithTheFetch disconnects while the server
// dials, and while it waits for the TLS handshake: no dial and no connection is
// left. The clock is a fake one that stands still meanwhile, so nothing ended
// because of a timeout.
func TestJwtRequestUriConnectionsEndWithTheFetch(t *testing.T) {
	t.Parallel()
	for _, connects := range []bool{false, true} {
		t.Run(fmt.Sprintf("connects %v", connects), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dialer := &silentDialer{connects: connects}
				transport := newJwtRequestUriTransport(dialer.dial)
				start := time.Now()
				for round := range 10 {
					ctx, cancel := context.WithCancel(t.Context())
					fetcher := newLimitedFetcher(ctx, transport, io.Discard)
					for range 16 {
						go func() { _, _ = fetcher.GetJwt("https://rp.example/request.jwt", clientNamed("a")) }()
					}
					synctest.Wait()
					if n := dialer.open.Load(); n != 16 {
						t.Fatalf("round %d: %d connections under way, want 16", round, n)
					}
					cancel()
					synctest.Wait()
					if n := dialer.open.Load(); n != 0 {
						t.Fatalf("round %d: %d connections left", round, n)
					}
				}
				if n := dialer.dials.Load(); n != 160 || !time.Now().Equal(start) {
					t.Fatalf("%d dials in %v", n, time.Since(start))
				}
			})
		})
	}
}

// TestJwtRequestUriClientsDoNotWaitForEachOther: while one client holds all its
// places at a host, another client is connected to the same host at once.
func TestJwtRequestUriClientsDoNotWaitForEachOther(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dialer := &silentDialer{}
		fetcher := newLimitedFetcher(ctx, newJwtRequestUriTransport(dialer.dial), io.Discard)
		start := time.Now()
		for _, step := range []struct {
			client  string
			fetches int
			dials   int64
		}{{"a", 16, 16}, {"b", 1, 17}, {"b", 15, 32}} {
			for range step.fetches {
				go func() { _, _ = fetcher.GetJwt("https://rp.example/request.jwt", clientNamed(step.client)) }()
			}
			synctest.Wait()
			if n := dialer.dials.Load(); n != step.dials || !time.Now().Equal(start) {
				t.Fatalf("client %s: %d dials after %v, want %d at once", step.client, n, time.Since(start), step.dials)
			}
		}
		cancel()
		synctest.Wait()
	})
}

// panickingTransport panics until it is told to stop.
type panickingTransport struct{ calm bool }

func (p *panickingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if !p.calm {
		panic("transport")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("header.payload.signature"))}, nil
}

func TestJwtRequestUriPlaceIsGivenBackAfterAPanic(t *testing.T) {
	t.Parallel()
	transport := &panickingTransport{}
	fetcher := newLimitedFetcher(t.Context(), transport, io.Discard)
	for i := range 20 {
		func() {
			defer func() {
				if recover() != "transport" {
					t.Fatalf("fetch %d did not reach the transport", i)
				}
			}()
			_, _ = fetcher.GetJwt("https://rp.example/request.jwt", clientNamed("a"))
		}()
		if fetcher.fetches.total != 0 || len(fetcher.fetches.byClient) != 0 {
			t.Fatalf("places still taken: %+v", fetcher.fetches)
		}
	}
	transport.calm = true
	if object, err := fetcher.GetJwt("https://rp.example/request.jwt", clientNamed("a")); object == "" || err != nil {
		t.Fatalf("object %q, err %v", object, err)
	}
}

// TestJwtRequestUriPlacesAreShared: the places belong to the process, not to
// the fetcher.
func TestJwtRequestUriPlacesAreShared(t *testing.T) {
	t.Parallel()
	options := config_options.NewWicketOptions()
	one := NewJwtRequestUriHttpClient(nil, options)
	other := NewJwtRequestUriHttpClient(&http.Client{Transport: &silentTransport{}}, options)
	if one.fetches == nil || one.fetches != other.fetches {
		t.Fatal("fetchers count their fetches separately")
	}
}

// TestJwtRequestUriConnectionsAreNotShared fetches through the transport of the
// default client, with a dialer that reaches the test server.
func TestJwtRequestUriConnectionsAreNotShared(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "header.payload.signature")
	}))
	t.Cleanup(server.Close)
	var dials atomic.Int64
	transport := newJwtRequestUriTransport(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	fetcher := newLimitedFetcher(t.Context(), transport, io.Discard)
	for range 5 {
		if object, err := fetcher.GetJwt(server.URL+"/request.jwt", nil); object != "header.payload.signature" || err != nil {
			t.Fatalf("object %q, err %v", object, err)
		}
	}
	if n := dials.Load(); n != 5 {
		t.Fatalf("%d dials, want 5", n)
	}
}

func TestJwtRequestUriTransportLimits(t *testing.T) {
	t.Parallel()
	// MaxConnsPerHost makes requests wait, also those of other clients.
	transport := newJwtRequestUriTransport(nil)
	if transport.MaxResponseHeaderBytes != 64<<10 || transport.MaxConnsPerHost != 0 || !transport.DisableKeepAlives || transport.Proxy != nil {
		t.Fatalf("%+v", transport)
	}
	if transport.TLSHandshakeTimeout > jwtRequestUriFetchTimeout {
		t.Fatalf("TLS handshake timeout %v", transport.TLSHandshakeTimeout)
	}
}

func TestJwtRequestUriDefaultClient(t *testing.T) {
	t.Parallel()
	options := config_options.NewWicketOptions()
	restricted := jwtRequestUriTransport()
	if NewJwtRequestUriHttpClient(nil, options).client.Transport != restricted ||
		NewJwtRequestUriHttpClient(http.DefaultClient, options).client.Transport != restricted {
		t.Fatal("no client and http.DefaultClient have to be restricted")
	}
	if NewJwtRequestUriHttpClient(&http.Client{}, options).client.Transport != nil {
		t.Fatal("a zero client was replaced")
	}
	own := &silentTransport{}
	if NewJwtRequestUriHttpClient(&http.Client{Transport: own}, options).client.Transport != own {
		t.Fatal("the transport of the host was replaced")
	}
}
