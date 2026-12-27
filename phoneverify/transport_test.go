// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package phoneverify

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// roundTripFunc is an http.RoundTripper made of a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// replaceDefaultTransport installs transport as http.DefaultTransport for the
// rest of the test, which therefore must not run in parallel.
func replaceDefaultTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original })
}

// TestVerifyDoesNotFollowRedirects checks that a redirect fails as a malformed
// response and that no other address gets a request.
//
// It does not run in parallel: other tests of the package close servers, which
// frees ports for reuse.
func TestVerifyDoesNotFollowRedirects(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fixtureSuccess)
	}))
	t.Cleanup(target.Close)

	locations := map[string]string{
		"valid location":     target.URL + "/elsewhere",
		"malformed location": "http://not a host/%zz",
		"no location":        "",
	}
	statuses := []int{
		http.StatusMultipleChoices, http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusNotModified, http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	}
	for _, status := range statuses {
		for name, location := range locations {
			t.Run(strconv.Itoa(status)+", "+name, func(t *testing.T) {
				rec := &recorder{}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rec.record(r)
					if location != "" {
						w.Header().Set("Location", location)
					}
					w.WriteHeader(status)
				}))
				t.Cleanup(srv.Close)
				verifier, err := NewVerifier(testConfig(srv.URL))
				require.NoError(t, err)

				phone, err := verifier.Verify(context.Background(), testToken)

				require.Nil(t, phone)
				require.ErrorIs(t, err, ErrMalformedResponse)
				require.NotErrorIs(t, err, ErrInvalidCredential)
				require.NotErrorIs(t, err, ErrRetryable)
				require.Contains(t, err.Error(), "status "+strconv.Itoa(status))

				query, _, _, _, calls := rec.snapshot()
				require.Equal(t, 1, calls)
				require.NotEmpty(t, query.Get("Signature"))
				hidden := []string{testToken, query.Get("Signature"), srv.URL, "Location"}
				if location != "" {
					hidden = append(hidden, location)
				}
				for _, text := range hidden {
					require.NotContains(t, err.Error(), text)
					require.NotContains(t, err.Error(), url.QueryEscape(text))
				}
			})
		}
	}
	require.Zero(t, followed.Load(), "the target of a redirect must not get a request")
}

// TestVerifyLeavesTheDefaultTransportAlone checks that neither the transport of
// the host nor a response it hands out is changed. It replaces a global variable
// and so does not run in parallel.
func TestVerifyLeavesTheDefaultTransportAlone(t *testing.T) {
	body := io.NopCloser(strings.NewReader(fixtureSuccess))
	response := &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          body,
		ContentLength: int64(len(fixtureSuccess)),
	}
	before := *response
	calls := 0
	// A pointer, so that identity can be compared.
	host := &struct{ http.RoundTripper }{roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return response, nil
	})}
	replaceDefaultTransport(t, host)

	verifier, err := NewVerifier(testConfig("http://phone.example.com"))
	require.NoError(t, err)
	phone, err := verifier.Verify(context.Background(), testToken)

	require.NoError(t, err)
	require.Equal(t, "13800001111", phone.Mobile)
	require.Equal(t, 1, calls)
	require.Same(t, host, http.DefaultTransport)
	require.Equal(t, before, *response)
	require.Equal(t, body, response.Body)

	// The client library changes the dialer of a transport of the standard type
	// if it gets hold of it.
	srv, _ := newStubServer(t, http.StatusOK, fixtureSuccess)
	standard := &http.Transport{}
	dialed := 0
	standard.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed++
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	t.Cleanup(standard.CloseIdleConnections)
	http.DefaultTransport = standard
	verifier, err = NewVerifier(testConfig(srv.URL))
	require.NoError(t, err)
	_, err = verifier.Verify(context.Background(), testToken)

	require.NoError(t, err)
	require.Same(t, standard, http.DefaultTransport)
	require.Equal(t, 1, dialed, "the dialer of the host must stay in use")
	require.Nil(t, standard.TLSClientConfig)
}

// TestVerifyBoundsTheResponseBody replaces a global variable and so does not run
// in parallel.
func TestVerifyBoundsTheResponseBody(t *testing.T) {
	const limit = 1 << 20
	padded := func(size int) string {
		return fixtureSuccess + strings.Repeat(" ", size-len(fixtureSuccess))
	}

	cases := map[string]struct {
		status int
		size   int
		want   error
	}{
		"a body at the limit":                         {status: http.StatusOK, size: limit},
		"over the limit":                              {status: http.StatusOK, size: limit + 1, want: ErrMalformedResponse},
		"over the limit with a refusal":               {status: http.StatusForbidden, size: limit + 1, want: ErrMalformedResponse},
		"over the limit with a server fault":          {status: http.StatusInternalServerError, size: limit + 1, want: ErrRetryable},
		"over the limit with too many requests":       {status: http.StatusTooManyRequests, size: limit + 1, want: ErrRetryable},
		"over the limit with a request timeout":       {status: http.StatusRequestTimeout, size: limit + 1, want: ErrRetryable},
		"far over the limit under a success status":   {status: http.StatusOK, size: 8 * limit, want: ErrMalformedResponse},
		"far over the limit under a gateway's status": {status: http.StatusBadGateway, size: 8 * limit, want: ErrRetryable},
	}
	check := func(t *testing.T, endpoint string, status int, want error) {
		t.Helper()
		verifier, err := NewVerifier(testConfig(endpoint))
		require.NoError(t, err)
		phone, err := verifier.Verify(context.Background(), testToken)
		if want == nil {
			require.NoError(t, err)
			require.Equal(t, "13800001111", phone.Mobile)
			return
		}
		require.Nil(t, phone)
		for _, category := range []error{ErrMalformedResponse, ErrRetryable, ErrInvalidCredential, ErrUnavailable} {
			if category == want {
				require.ErrorIs(t, err, category)
			} else {
				require.NotErrorIs(t, err, category)
			}
		}
		require.Contains(t, err.Error(), "response with status "+strconv.Itoa(status)+" is larger than 1048576 bytes")
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, rec := newStubServer(t, tc.status, padded(tc.size))
			check(t, srv.URL, tc.status, tc.want)
			_, _, _, _, calls := rec.snapshot()
			require.Equal(t, 1, calls)
		})
	}

	// The limit counts what is read, so a transport that decompresses cannot
	// turn a small response into an unbounded one.
	t.Run("a transport that decompresses", func(t *testing.T) {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, err := io.WriteString(writer, padded(limit+1))
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		require.Less(t, compressed.Len(), limit)
		srv, _ := newStubServer(t, http.StatusOK, compressed.String())

		var encodings []string
		original := http.DefaultTransport
		replaceDefaultTransport(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			encodings = append(encodings, r.Header.Get("Accept-Encoding"))
			resp, err := original.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			reader, err := gzip.NewReader(resp.Body)
			if err != nil {
				return nil, err
			}
			resp.Body = struct {
				io.Reader
				io.Closer
			}{reader, resp.Body}
			return resp, nil
		}))

		check(t, srv.URL, http.StatusOK, ErrMalformedResponse)
		require.Equal(t, []string{"identity"}, encodings)
	})
}

// closeRecorder is a response body that remembers being closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// A refused redirect must not keep its connection. The test replaces a global
// variable and so does not run in parallel.
func TestVerifyClosesTheBodyOfARedirect(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("moved")}
	replaceDefaultTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {"http://elsewhere.example.com"}},
			Body:       body,
		}, nil
	}))
	verifier, err := NewVerifier(testConfig("http://phone.example.com"))
	require.NoError(t, err)

	_, err = verifier.Verify(context.Background(), testToken)

	require.ErrorIs(t, err, ErrMalformedResponse)
	require.True(t, body.closed, "the body of the redirect must be closed")
}
