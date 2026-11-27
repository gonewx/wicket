// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/services"
)

// closeRecordingBody records whether the response body was closed and how
// many bytes were read from it.
type closeRecordingBody struct {
	io.ReadCloser
	closed *atomic.Bool
	read   *atomic.Int64
}

func (b closeRecordingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	return n, err
}

func (b closeRecordingBody) Close() error {
	b.closed.Store(true)
	return b.ReadCloser.Close()
}

// closeRecordingTransport wraps every response body so the test can see it
// closed.
type closeRecordingTransport struct {
	next   http.RoundTripper
	closed atomic.Bool
	read   atomic.Int64
}

func (t *closeRecordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	response.Body = closeRecordingBody{ReadCloser: response.Body, closed: &t.closed, read: &t.read}
	return response, nil
}

// deadlineRecordingTransport records the deadline of every request's context
// before forwarding it.
type deadlineRecordingTransport struct {
	next      http.RoundTripper
	deadlines chan deadlineSeen
}

type deadlineSeen struct {
	deadline time.Time
	ok       bool
}

func (t *deadlineRecordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	deadline, ok := request.Context().Deadline()
	select {
	case t.deadlines <- deadlineSeen{deadline: deadline, ok: ok}:
	default:
	}
	return t.next.RoundTrip(request)
}

type receivedLogoutPost struct {
	method      string
	contentType string
	token       string
}

// newLogoutRelyingParty starts a relying party answering status and returns a
// channel receiving each post it saw.
func newLogoutRelyingParty(t *testing.T, status int) (*httptest.Server, <-chan receivedLogoutPost) {
	t.Helper()
	received := make(chan receivedLogoutPost, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		received <- receivedLogoutPost{
			method:      r.Method,
			contentType: r.Header.Get("Content-Type"),
			token:       r.PostForm.Get("logout_token"),
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.Repeat("x", 128)))
	}))
	t.Cleanup(srv.Close)
	return srv, received
}

func newTestLogoutHttpClient(client *http.Client) (*BackChannelLogoutHttpClient, *bytes.Buffer) {
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewBackChannelLogoutHttpClient(logger, client), logs
}

func TestBackChannelLogoutHttpClientPostsTheLogoutTokenAsAForm(t *testing.T) {
	srv, received := newLogoutRelyingParty(t, http.StatusOK)
	transport := &closeRecordingTransport{next: srv.Client().Transport}
	client, logs := newTestLogoutHttpClient(&http.Client{Transport: transport})

	err := client.Post(srv.URL+"/bc", url.Values{"logout_token": {"token-value"}})

	require.NoError(t, err)
	post := <-received
	require.Equal(t, http.MethodPost, post.method)
	require.Equal(t, "application/x-www-form-urlencoded", post.contentType)
	require.Equal(t, "token-value", post.token)
	require.True(t, transport.closed.Load(), "response body must be closed")
	require.Equal(t, int64(128), transport.read.Load(), "a small body is read in full before close")
	require.NotContains(t, logs.String(), "level=ERROR")
	require.NotContains(t, logs.String(), "level=WARN")
	require.NotContains(t, logs.String(), "token-value")
}

func TestBackChannelLogoutHttpClientTreatsNoContentAsSuccess(t *testing.T) {
	srv, _ := newLogoutRelyingParty(t, http.StatusNoContent)
	transport := &closeRecordingTransport{next: srv.Client().Transport}
	client, logs := newTestLogoutHttpClient(&http.Client{Transport: transport})

	err := client.Post(srv.URL, url.Values{"logout_token": {"token-value"}})

	require.NoError(t, err)
	require.True(t, transport.closed.Load(), "response body must be closed")
	require.NotContains(t, logs.String(), "level=ERROR")
	require.NotContains(t, logs.String(), "level=WARN")
}

func TestBackChannelLogoutHttpClientReturnsUnsuccessfulStatuses(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv, _ := newLogoutRelyingParty(t, status)
			transport := &closeRecordingTransport{next: srv.Client().Transport}
			client, logs := newTestLogoutHttpClient(&http.Client{
				Transport: transport,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			})

			err := client.Post(srv.URL, url.Values{"logout_token": {"token-value"}})

			require.Error(t, err)
			require.Contains(t, err.Error(), "status "+strconv.Itoa(status))
			require.NotContains(t, err.Error(), "token-value")
			require.True(t, transport.closed.Load(), "response body must be closed")
			require.NotContains(t, logs.String(), "level=ERROR")
		})
	}
}

func TestBackChannelLogoutHttpClientReturnsRedirectsItDoesNotFollow(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var redirectedHits atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/redirected", func(w http.ResponseWriter, r *http.Request) {
				redirectedHits.Add(1)
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("/bc", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/redirected")
				w.WriteHeader(status)
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			transport := &closeRecordingTransport{next: srv.Client().Transport}
			client, _ := newTestLogoutHttpClient(&http.Client{Transport: transport})

			err := client.Post(srv.URL+"/bc", url.Values{"logout_token": {"token-value"}})

			require.Error(t, err)
			require.Contains(t, err.Error(), "status "+strconv.Itoa(status))
			require.Zero(t, redirectedHits.Load(), "the redirect target must not be posted to")
			require.True(t, transport.closed.Load(), "response body must be closed")
		})
	}
}

// newRedirectingRelyingParty starts a relying party answering status with a
// Location on another server, and returns its logout URI and a counter of the
// posts the redirect target received.
func newRedirectingRelyingParty(t *testing.T, status int) (string, *atomic.Int32) {
	t.Helper()
	var redirectedHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/elsewhere")
		w.WriteHeader(status)
	}))
	t.Cleanup(rp.Close)
	return rp.URL + "/bc", &redirectedHits
}

var redirectStatuses = []int{
	http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
	http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
}

func TestBackChannelLogoutHttpClientNeverFollowsRedirectsOfAnInjectedClient(t *testing.T) {
	for _, status := range redirectStatuses {
		t.Run(http.StatusText(status), func(t *testing.T) {
			logoutUri, redirectedHits := newRedirectingRelyingParty(t, status)
			transport := &closeRecordingTransport{next: http.DefaultTransport}
			jar := &noCookies{}
			host := &http.Client{Transport: transport, Timeout: 7 * time.Second, Jar: jar} // follows redirects
			client, logs := newTestLogoutHttpClient(host)

			err := client.Post(logoutUri, url.Values{"logout_token": {"token-value"}})

			require.Error(t, err)
			require.Contains(t, err.Error(), "status "+strconv.Itoa(status))
			require.NotContains(t, err.Error(), "token-value")
			require.Zero(t, redirectedHits.Load(), "the redirect target must not be posted to")
			require.True(t, transport.closed.Load(), "response body must be closed")
			require.NotContains(t, logs.String(), "level=ERROR")
			require.NotContains(t, logs.String(), "level=WARN")

			// The host's client is left as it was; the copy keeps its other fields.
			require.Nil(t, host.CheckRedirect)
			require.Same(t, transport, host.Transport)
			require.Equal(t, 7*time.Second, host.Timeout)
			require.Same(t, jar, host.Jar)
			require.NotSame(t, host, client.client)
			require.Same(t, transport, client.client.Transport)
			require.Equal(t, 7*time.Second, client.client.Timeout)
			require.Same(t, jar, client.client.Jar)
		})
	}
}

func TestBackChannelLogoutHttpClientIgnoresTheHostsCheckRedirect(t *testing.T) {
	for _, status := range redirectStatuses {
		t.Run(http.StatusText(status), func(t *testing.T) {
			logoutUri, redirectedHits := newRedirectingRelyingParty(t, status)
			var hostCalls atomic.Int32
			hostCheckRedirect := func(*http.Request, []*http.Request) error {
				hostCalls.Add(1)
				return nil // would follow
			}
			host := &http.Client{CheckRedirect: hostCheckRedirect}
			client, _ := newTestLogoutHttpClient(host)

			err := client.Post(logoutUri, url.Values{"logout_token": {"token-value"}})

			require.Error(t, err)
			require.Contains(t, err.Error(), "status "+strconv.Itoa(status))
			require.Zero(t, redirectedHits.Load(), "the redirect target must not be posted to")
			require.Zero(t, hostCalls.Load(), "the host's CheckRedirect must not be called")
			require.Equal(t, reflect.ValueOf(hostCheckRedirect).Pointer(), reflect.ValueOf(host.CheckRedirect).Pointer(),
				"the host's CheckRedirect must be left in place")
		})
	}
}

// noCookies is a cookie jar that stores nothing.
type noCookies struct{}

func (*noCookies) SetCookies(*url.URL, []*http.Cookie) {}
func (*noCookies) Cookies(*url.URL) []*http.Cookie     { return nil }

func TestBackChannelLogoutHttpClientDrainsALargeBodyOnlyUpToTheLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20))
	}))
	t.Cleanup(srv.Close)
	transport := &closeRecordingTransport{next: srv.Client().Transport}
	client, _ := newTestLogoutHttpClient(&http.Client{Transport: transport})

	require.NoError(t, client.Post(srv.URL, url.Values{"logout_token": {"token-value"}}))

	require.True(t, transport.closed.Load(), "response body must be closed")
	read := transport.read.Load()
	require.Greater(t, read, int64(0))
	require.LessOrEqual(t, read, int64(backChannelLogoutDrainLimit))
}

func TestBackChannelLogoutHttpClientUsesTheDefaultTimeout(t *testing.T) {
	client, _ := newTestLogoutHttpClient(&http.Client{})

	require.Equal(t, BackChannelLogoutTimeout, client.timeout)
}

func TestBackChannelLogoutHttpClientHonorsAShorterClientTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	// Cleanups run last-in first-out: the handler is released before the
	// server waits for it to return.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	client, _ := newTestLogoutHttpClient(&http.Client{Timeout: 100 * time.Millisecond})
	client.timeout = 30 * time.Second

	err := client.Post(srv.URL, url.Values{"logout_token": {"token-value"}})

	// The client's own Timeout ended the post, not the post's 30s deadline:
	// only the former is reported as "Client.Timeout exceeded".
	require.Error(t, err)
	require.Contains(t, err.Error(), "Client.Timeout exceeded")
}

func TestBackChannelLogoutHttpClientReportsTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	target := srv.URL
	srv.Close()
	client, logs := newTestLogoutHttpClient(&http.Client{})

	err := client.Post(target, url.Values{"logout_token": {"token-value"}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "post back-channel logout: ")
	var urlErr *url.Error
	require.True(t, errors.As(err, &urlErr), "the transport error is wrapped, got %v", err)
	require.NotContains(t, err.Error(), "token-value")

	err = client.Post("://not a url", url.Values{"logout_token": {"token-value"}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "create back-channel logout request: ")
	require.NotContains(t, err.Error(), "token-value")

	// Failures are returned, not logged: the caller logs them once.
	require.NotContains(t, logs.String(), "level=ERROR")
	require.NotContains(t, logs.String(), "level=WARN")
	require.NotContains(t, logs.String(), "token-value")
}

func TestBackChannelLogoutHttpClientBoundsAHangingRelyingParty(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	// Cleanups run last-in first-out: the handler is released before the
	// server waits for it to return.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	transport := &deadlineRecordingTransport{next: http.DefaultTransport, deadlines: make(chan deadlineSeen, 1)}
	client, _ := newTestLogoutHttpClient(&http.Client{Transport: transport}) // no Timeout of its own
	const timeout = 200 * time.Millisecond
	client.timeout = timeout

	before := time.Now()
	err := client.Post(srv.URL, url.Values{"logout_token": {"token-value"}})
	after := time.Now()

	// The handler only returns at cleanup, so the post can only have ended at
	// its own deadline.
	require.Error(t, err)
	require.True(t, errors.Is(err, context.DeadlineExceeded), "want deadline exceeded, got %v", err)
	// The deadline the request carried is c.timeout, not the default.
	var seen deadlineSeen
	select {
	case seen = <-transport.deadlines:
	default:
		t.Fatal("the request never reached the transport")
	}
	require.True(t, seen.ok, "the request must carry a deadline")
	require.False(t, seen.deadline.Before(before.Add(timeout)), "deadline %v is earlier than %v", seen.deadline, before.Add(timeout))
	require.False(t, seen.deadline.After(after.Add(timeout)), "deadline %v is later than %v", seen.deadline, after.Add(timeout))
}

func TestBackChannelLogoutHttpClientWithoutAClient(t *testing.T) {
	client, _ := newTestLogoutHttpClient(nil)

	require.NotPanics(t, func() {
		require.Error(t, client.Post("https://rp.wicket.test/bc", url.Values{"logout_token": {"token-value"}}))
	})
}

func TestBackChannelLogoutHttpClientFallsBackToTheDefaultTimeout(t *testing.T) {
	srv, _ := newLogoutRelyingParty(t, http.StatusOK)
	client := &BackChannelLogoutHttpClient{client: srv.Client()} // zero timeout, nil logger

	require.NoError(t, client.Post(srv.URL, url.Values{"logout_token": {"token-value"}}))
}

// useRealLogoutHttpClient replaces the fixture's recording poster with the
// real HTTP client.
func useRealLogoutHttpClient(f *deliveryFixture, client *http.Client) {
	logger := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.service.client = services.BackChannelLogoutHttpClient(NewBackChannelLogoutHttpClient(logger, client))
}

func TestBackchannelLogoutDeliveryOverHttpReportsOnlyUnsuccessfulStatuses(t *testing.T) {
	t.Run("204 is delivered", func(t *testing.T) {
		srv, received := newLogoutRelyingParty(t, http.StatusNoContent)
		f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: srv.URL + "/bc", SubjectId: "bob"})
		useRealLogoutHttpClient(f, srv.Client())

		f.send(t)

		post := <-received
		require.NotEmpty(t, post.token)
		require.NotContains(t, f.logs.String(), "delivery failed")
		require.NotContains(t, f.logs.String(), "level=ERROR")
		require.NotContains(t, f.logs.String(), post.token)
	})

	t.Run("500 is reported", func(t *testing.T) {
		srv, received := newLogoutRelyingParty(t, http.StatusInternalServerError)
		f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: srv.URL + "/bc", SubjectId: "bob"})
		useRealLogoutHttpClient(f, srv.Client())

		f.send(t)

		post := <-received
		logs := f.logs.String()
		require.Contains(t, logs, `msg="back-channel logout: delivery failed" client_id=rp`)
		require.Contains(t, logs, "status 500")
		require.NotContains(t, logs, post.token)
	})
}

func TestBackchannelLogoutDeliveryOverHttpEndsAHangingPost(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: srv.URL + "/bc", SubjectId: "bob"})
	logger := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	poster := NewBackChannelLogoutHttpClient(logger, &http.Client{}) // no Timeout of its own
	poster.timeout = 200 * time.Millisecond
	f.service.client = poster
	// The round's bound is two orders of magnitude above the post's 200ms
	// deadline, so the round returns because the post itself ended: the
	// absence of the wait-bound log, not the elapsed time, is the proof.
	f.service.timeout = 30 * time.Second

	f.send(t)

	logs := f.logs.String()
	require.Contains(t, logs, `msg="back-channel logout: delivery failed" client_id=rp`)
	require.Equal(t, 1, strings.Count(logs, "context deadline exceeded"), "the post's deadline is reported once")
	require.NotContains(t, logs, "delivery still running at the wait bound")
	require.Equal(t, 1, strings.Count(logs, "delivery failed"), "the failure is logged exactly once")
	require.NotContains(t, logs, "level=ERROR")
}

func TestBackchannelLogoutDeliveryOverHttpDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			logoutUri, redirectedHits := newRedirectingRelyingParty(t, status)
			f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: logoutUri, SubjectId: "bob"})
			host := &http.Client{} // follows redirects by default
			useRealLogoutHttpClient(f, host)

			f.send(t)

			require.Zero(t, redirectedHits.Load(), "the redirect target must not receive the logout token")
			require.Nil(t, host.CheckRedirect, "the host's client must not be modified")
			logs := f.logs.String()
			require.Equal(t, 1, strings.Count(logs, "delivery failed"), "the failure is logged exactly once")
			require.Contains(t, logs, `msg="back-channel logout: delivery failed" client_id=rp`)
			require.Contains(t, logs, "status "+strconv.Itoa(status))
			require.NotContains(t, logs, "level=ERROR")
		})
	}
}

func TestBackchannelLogoutDeliveryOverHttpLogsARefusedConnectionOnce(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	logoutUri := srv.URL + "/bc"
	srv.Close()
	f := newDeliveryFixture(&services.BackchannelLogoutRequest{ClientId: "rp", LogoutUri: logoutUri, SubjectId: "bob"})
	useRealLogoutHttpClient(f, &http.Client{})

	f.send(t)

	logs := f.logs.String()
	require.Equal(t, 1, strings.Count(logs, "delivery failed"), "the failure is logged exactly once")
	require.Contains(t, logs, `msg="back-channel logout: delivery failed" client_id=rp`)
	require.Contains(t, logs, "post back-channel logout: ")
	require.NotContains(t, logs, "level=ERROR")
}
