// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// fixedTransport gives every request the same answer and keeps the last
// request.
type fixedTransport struct {
	status      int
	contentType string
	body        string
	err         error
	request     *http.Request
}

func (a *fixedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	a.request = r
	if a.err != nil {
		return nil, a.err
	}
	return &http.Response{
		StatusCode: a.status,
		Header:     http.Header{"Content-Type": {a.contentType}, "Location": {"https://rp.example/elsewhere"}},
		Body:       io.NopCloser(strings.NewReader(a.body)),
		Request:    r,
	}, nil
}

// TestJwtRequestUriFailureReasons checks the whole text of the error, which
// goes to the log: the reason, the client and the host, and nothing else of the
// address or of the answer.
func TestJwtRequestUriFailureReasons(t *testing.T) {
	t.Parallel()
	const object = "header.payload.signature"
	limit := config_options.NewWicketOptions().InputLengthRestrictions.Jwt
	for name, tc := range map[string]struct {
		uri       string
		transport fixedTransport
		strict    bool
		want      string
		wantFetch bool
	}{
		"accepted":                   {transport: fixedTransport{status: 200, body: object}, wantFetch: true},
		"largest object":             {transport: fixedTransport{status: 200, body: strings.Repeat("a", limit)}, wantFetch: true},
		"media type with parameters": {transport: fixedTransport{status: 200, body: object, contentType: "Application/OAuth-Authz-Req+JWT; charset=utf-8"}, strict: true, wantFetch: true},
		"other media type":           {transport: fixedTransport{status: 200, body: object, contentType: "application/jwt"}, strict: true, want: "content_type", wantFetch: true},
		"no media type":              {transport: fixedTransport{status: 200, body: object}, strict: true, want: "content_type", wantFetch: true},
		"redirect":                   {transport: fixedTransport{status: 302, body: object}, want: "status", wantFetch: true},
		"not found":                  {transport: fixedTransport{status: 404, body: object}, want: "status", wantFetch: true},
		"empty":                      {transport: fixedTransport{status: 200}, want: "empty", wantFetch: true},
		"too large":                  {transport: fixedTransport{status: 200, body: strings.Repeat("a", limit+1)}, want: "too_large", wantFetch: true},
		"network error":              {transport: fixedTransport{err: errors.New("dial tcp 10.0.0.5:8443: secret detail")}, want: "transport", wantFetch: true},
		"http":                       {uri: "http://rp.example:8443/path?query", want: "invalid_uri"},
		"user information":           {uri: "https://user:password@rp.example:8443/path?query", want: "invalid_uri"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fetcher := newLimitedFetcher(t.Context(), &tc.transport, io.Discard)
			fetcher.options.StrictJarValidation = tc.strict
			uri := tc.uri
			if uri == "" {
				uri = "https://rp.example:8443/path?query#fragment"
			}
			body, err := fetcher.GetJwt(uri, clientNamed("web"))
			if fetched := tc.transport.request != nil; fetched != tc.wantFetch {
				t.Fatalf("fetched %v, want %v", fetched, tc.wantFetch)
			}
			if tc.wantFetch && tc.transport.request.Header.Get("Accept") == "" {
				t.Error("no Accept header")
			}
			if tc.want == "" {
				if err != nil || body != tc.transport.body {
					t.Fatalf("%d bytes, err %v", len(body), err)
				}
				return
			}
			if want := tc.want + ` (client "web", host "rp.example:8443")`; body != "" || err == nil || err.Error() != want {
				t.Fatalf("%d bytes, err %v, want %s", len(body), err, want)
			}
		})
	}
}

func TestJwtRequestUriWithoutHost(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"", "https:///path", "https://:8443/path", "https:rp.example/path", "https://%zz", "//rp.example/path", "urn:example:request"} {
		transport := &fixedTransport{status: 200, body: "header.payload.signature"}
		_, err := newLimitedFetcher(t.Context(), transport, io.Discard).GetJwt(uri, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "invalid_uri ") || transport.request != nil {
			t.Errorf("%q: err %v, fetched %v", uri, err, transport.request != nil)
		}
	}
}

// TestJwtRequestUriRefusedAddresses: the default dialer connects to public
// addresses only, however the address is written. No connection is made here,
// not even when the restriction is missing: what it lets through is recorded
// and stopped right before the connection.
func TestJwtRequestUriRefusedAddresses(t *testing.T) {
	t.Parallel()
	dialer := newJwtRequestUriDialer()
	if dialer.ControlContext != nil {
		t.Fatal("ControlContext takes the place of Control")
	}
	restriction := dialer.Control
	var let []string
	dialer.Control = func(network, address string, conn syscall.RawConn) error {
		if restriction != nil {
			if err := restriction(network, address, conn); err != nil {
				return err
			}
		}
		let = append(let, address)
		return errors.New("stopped by the test")
	}
	fetcher := newLimitedFetcher(t.Context(), newJwtRequestUriTransport(dialer.DialContext), io.Discard)
	fetch := func(host string) error {
		_, err := fetcher.GetJwt("https://"+host+":443/request.jwt", nil)
		return err
	}
	for _, host := range []string{
		"127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"[::]", "[::1]", "[fd00::1]", "[fe80::1]", "[::ffff:127.0.0.1]", "[::ffff:10.0.0.5]", "[64:ff9b::7f00:1]",
		"[::%25eth0]", "[::1%25eth0]", "[fd00::1%25eth0]", "[64:ff9b::7f00:1%25eth0]",
	} {
		if err := fetch(host); err == nil || !strings.HasPrefix(err.Error(), "refused_address ") {
			t.Errorf("%s: err = %v", host, err)
		}
	}
	if len(let) != 0 {
		t.Errorf("let through: %v", let)
	}
	let = nil
	if err := fetch("93.184.216.34"); err == nil || !strings.HasPrefix(err.Error(), "transport ") || !slices.Equal(let, []string{"93.184.216.34:443"}) {
		t.Errorf("public address: err = %v, let through: %v", err, let)
	}
}

// TestJwtRequestUriPolicyComesBeforeThePlaces: the policy is asked while no
// place is taken, also when all of them are, so that addresses it refuses never
// use one up.
func TestJwtRequestUriPolicyComesBeforeThePlaces(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		transport := &silentTransport{}
		fetcher := newLimitedFetcher(ctx, transport, io.Discard)
		const allowed, unknown = "https://rp.example/request.jwt#hash", "https://other.example/request.jwt"
		asked := map[string]int{}
		fetcher.SetPolicy(func(_ context.Context, client *storage_models.Client, uri string) bool {
			if client.ClientId != "a" {
				t.Errorf("asked for client %q", client.ClientId)
			}
			asked[uri]++
			return uri == allowed
		})
		refuse := func(places int) {
			t.Helper()
			before := asked[unknown]
			_, err := fetcher.GetJwt(unknown, clientNamed("a"))
			if err == nil || !strings.HasPrefix(err.Error(), "not_allowed ") || asked[unknown] != before+1 || fetcher.fetches.total != places {
				t.Fatalf("err %v, asked %d times, %d places taken, want %d", err, asked[unknown]-before, fetcher.fetches.total, places)
			}
		}
		for range 20 {
			refuse(0)
		}
		for range 16 {
			go func() { _, _ = fetcher.GetJwt(allowed, clientNamed("a")) }()
			synctest.Wait()
		}
		refuse(16)
		if n := transport.calls.Load(); n != 16 {
			t.Fatalf("%d fetches, want 16", n)
		}
		cancel()
		synctest.Wait()
	})
}

// TestJwtRequestUriPolicyCountsAgainstTheTimeLimit: a policy that waits for its
// context ends with the time limit, and nothing is fetched afterwards even when
// it allows the address.
func TestJwtRequestUriPolicyCountsAgainstTheTimeLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		transport := &silentTransport{}
		fetcher := newLimitedFetcher(t.Context(), transport, io.Discard)
		fetcher.SetPolicy(func(ctx context.Context, _ *storage_models.Client, _ string) bool {
			<-ctx.Done()
			return true
		})
		start := time.Now()
		_, err := fetcher.GetJwt("https://rp.example/request.jwt", nil)
		if err == nil || !strings.HasPrefix(err.Error(), "timeout ") || time.Since(start) != 10*time.Second || transport.calls.Load() != 0 {
			t.Fatalf("err %v after %v, %d fetches", err, time.Since(start), transport.calls.Load())
		}
	})
}

// TestJwtRequestUriShorterClientTimeout: a client of the host may give up
// earlier.
func TestJwtRequestUriShorterClientTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fetcher := NewJwtRequestUriHttpClient(&http.Client{Transport: &silentTransport{}, Timeout: 3 * time.Second}, config_options.NewWicketOptions())
		fetcher.fetches = &fetchLimiter{}
		start := time.Now()
		_, err := fetcher.GetJwt("https://rp.example/request.jwt", nil)
		if err == nil || !strings.HasPrefix(err.Error(), "timeout ") || time.Since(start) != 3*time.Second {
			t.Fatalf("err %v after %v", err, time.Since(start))
		}
	})
}
