// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage/models"
)

func TestBackchannelAuthenticationNotificationServiceTable(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		statusCode int
		request    func(string) *models.BackchannelAuthenticationRequest
		wantErr    bool
		wantCall   bool
	}{
		{
			name:       "sends auth request id with bearer notification token",
			statusCode: http.StatusNoContent,
			request: func(endpoint string) *models.BackchannelAuthenticationRequest {
				return &models.BackchannelAuthenticationRequest{
					RequestId:                  "auth-request-id",
					DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
					ClientNotificationEndpoint: endpoint,
					ClientNotificationToken:    "notification-token",
				}
			},
			wantCall: true,
		},
		{
			name:       "refuses empty endpoint",
			statusCode: http.StatusNoContent,
			request: func(string) *models.BackchannelAuthenticationRequest {
				return &models.BackchannelAuthenticationRequest{
					RequestId:               "auth-request-id",
					DeliveryMode:            wicket.BackchannelTokenDeliveryModesPing,
					ClientNotificationToken: "notification-token",
				}
			},
			wantErr: true,
		},
		{
			name:       "returns error for failed notification endpoint",
			statusCode: http.StatusBadGateway,
			request: func(endpoint string) *models.BackchannelAuthenticationRequest {
				return &models.BackchannelAuthenticationRequest{
					RequestId:                  "auth-request-id",
					DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
					ClientNotificationEndpoint: endpoint,
					ClientNotificationToken:    "notification-token",
				}
			},
			wantErr:  true,
			wantCall: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			calls := 0
			method := ""
			authorization := ""
			authReqID := ""
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				method = r.Method
				authorization = r.Header.Get("authorization")
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode body: %v", err)
				}
				authReqID = body["auth_req_id"]
				w.WriteHeader(tt.statusCode)
			}))
			defer server.Close()

			err := NewBackchannelAuthenticationNotificationService(server.Client()).Notify(t.Context(), tt.request(server.URL))
			if tt.wantErr && err == nil {
				t.Fatal("error = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("notify: %v", err)
			}
			if tt.wantErr && tt.wantCall && err.Error() != "backchannel authentication notification failed" {
				t.Fatalf("error = %v", err)
			}
			if tt.wantCall && calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
			if !tt.wantCall && calls != 0 {
				t.Fatalf("calls = %d, want 0", calls)
			}
			if tt.wantCall {
				if method != http.MethodPost {
					t.Fatalf("method = %s, want POST", method)
				}
				if authorization != "Bearer notification-token" {
					t.Fatalf("authorization = %q", authorization)
				}
				if authReqID != "auth-request-id" {
					t.Fatalf("auth_req_id = %q", authReqID)
				}
			}
		})
	}
}

func TestBackchannelAuthenticationNotificationServiceDefaultClient(t *testing.T) {
	t.Parallel()

	client := NewBackchannelAuthenticationNotificationService(nil).client
	if client == http.DefaultClient {
		t.Fatal("client = http.DefaultClient, want a new client")
	}
	if BackchannelAuthenticationNotificationTimeout != 5*time.Second {
		t.Fatalf("timeout constant = %v, want 5s", BackchannelAuthenticationNotificationTimeout)
	}
	if client.Timeout != BackchannelAuthenticationNotificationTimeout {
		t.Fatalf("timeout = %v, want %v", client.Timeout, BackchannelAuthenticationNotificationTimeout)
	}
	// A nil transport is http.DefaultTransport.
	if client.Transport != nil {
		t.Fatalf("transport = %T, want nil", client.Transport)
	}
	if client.CheckRedirect == nil {
		t.Fatal("CheckRedirect = nil, want redirects not followed")
	}
	if err := client.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect error = %v, want %v", err, http.ErrUseLastResponse)
	}
}

// notificationRequest is one request received by a redirecting endpoint.
type notificationRequest struct {
	method        string
	path          string
	authorization string
	body          string
}

// newRedirectingNotificationServer starts a TLS server that answers /notify with statusCode and a
// Location on the same host, where the Go default policy keeps the
// Authorization header, and any other path with 204. It returns the endpoint,
// a transport that trusts the server and a function that closes the server and
// returns the requests it received.
func newRedirectingNotificationServer(t *testing.T, statusCode int) (string, http.RoundTripper, func() []notificationRequest) {
	t.Helper()

	var mu sync.Mutex
	var requests []notificationRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		mu.Lock()
		requests = append(requests, notificationRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(body)})
		mu.Unlock()
		if r.URL.Path == "/notify" {
			w.Header().Set("Location", "/target")
			w.WriteHeader(statusCode)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/notify", server.Client().Transport, func() []notificationRequest {
		server.Close()
		mu.Lock()
		defer mu.Unlock()
		return requests
	}
}

func TestBackchannelAuthenticationNotificationServiceDefaultClientRedirects(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{"200", http.StatusOK, false},
		{"204", http.StatusNoContent, false},
		{"301", http.StatusMovedPermanently, true},
		{"302", http.StatusFound, true},
		{"303", http.StatusSeeOther, true},
		{"307", http.StatusTemporaryRedirect, true},
		{"308", http.StatusPermanentRedirect, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			endpoint, transport, received := newRedirectingNotificationServer(t, tt.statusCode)
			service := NewBackchannelAuthenticationNotificationService(nil)
			service.client.Transport = transport
			err := service.Notify(t.Context(), &models.BackchannelAuthenticationRequest{
				RequestId:                  "auth-request-id",
				DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
				ClientNotificationEndpoint: endpoint,
				ClientNotificationToken:    "notification-token",
			})
			if tt.wantErr && (err == nil || err.Error() != "backchannel authentication notification failed") {
				t.Fatalf("error = %v, want the notification failure", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("notify: %v", err)
			}
			want := []notificationRequest{
				{http.MethodPost, "/notify", "Bearer notification-token", `{"auth_req_id":"auth-request-id"}`},
			}
			if got := received(); !slices.Equal(got, want) {
				t.Fatalf("requests = %+v, want %+v", got, want)
			}
		})
	}
}

// An injected client never follows a redirect, whatever its own policy, and
// is not modified: following one would hand the notification token to the
// redirect target.
func TestNotifyInjectedClientDoesNotFollowRedirect(t *testing.T) {
	t.Parallel()

	for _, statusCode := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		endpoint, transport, received := newRedirectingNotificationServer(t, statusCode)
		consulted := false
		injected := &http.Client{Timeout: time.Minute, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			consulted = true
			return nil
		}}
		err := NewBackchannelAuthenticationNotificationService(injected).Notify(t.Context(), &models.BackchannelAuthenticationRequest{
			RequestId:                  "auth-request-id",
			DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
			ClientNotificationEndpoint: endpoint,
			ClientNotificationToken:    "notification-token",
		})
		if err == nil || err.Error() != "backchannel authentication notification failed" {
			t.Fatalf("%d: error = %v, want the notification failure", statusCode, err)
		}
		want := []notificationRequest{
			{http.MethodPost, "/notify", "Bearer notification-token", `{"auth_req_id":"auth-request-id"}`},
		}
		if got := received(); !slices.Equal(got, want) {
			t.Fatalf("%d: requests = %+v, want %+v", statusCode, got, want)
		}
		if consulted {
			t.Fatalf("%d: the redirect policy of the host was consulted", statusCode)
		}
		if err := injected.CheckRedirect(nil, nil); err != nil || !consulted {
			t.Fatalf("%d: the client of the host was modified", statusCode)
		}
	}
}

func TestBackchannelAuthenticationNotificationServiceKeepsInjectedClientSettings(t *testing.T) {
	t.Parallel()

	for _, timeout := range []time.Duration{0, time.Minute} {
		transport, jar := &http.Transport{}, &noCookies{}
		injected := &http.Client{Timeout: timeout, Transport: transport, Jar: jar}
		service := NewBackchannelAuthenticationNotificationService(injected)
		if service.client == injected {
			t.Fatalf("timeout %v: the client of the host is used without a copy", timeout)
		}
		if service.client.Timeout != timeout || service.client.Transport != transport || service.client.Jar != jar {
			t.Fatalf("timeout %v: the copy lost a setting: %+v", timeout, service.client)
		}
		if injected.Timeout != timeout || injected.Transport != transport || injected.CheckRedirect != nil || injected.Jar != jar {
			t.Fatalf("timeout %v: injected client was modified: %+v", timeout, injected)
		}
	}
}

func TestBackchannelAuthenticationNotificationServiceDefaultClientTimesOut(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		service := NewBackchannelAuthenticationNotificationService(nil)
		// The bubble's clock only advances when every goroutine is durably
		// blocked, which real network I/O is not, so the default client's
		// transport is replaced with one that dials an in-memory endpoint, which
		// reads the request and never answers.
		received := make(chan int64, 1)
		transport := &http.Transport{
			// DialTLSContext returns the connection as it is, so the endpoint
			// reads plain HTTP.
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				clientConn, serverConn := net.Pipe()
				go func() {
					defer serverConn.Close()
					n, _ := io.Copy(io.Discard, serverConn)
					received <- n
				}()
				return clientConn, nil
			},
		}
		service.client.Transport = transport
		defer transport.CloseIdleConnections()

		start := time.Now()
		err := service.Notify(context.Background(), &models.BackchannelAuthenticationRequest{
			RequestId:                  "auth-request-id",
			DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
			ClientNotificationEndpoint: "https://client.example/notify",
			ClientNotificationToken:    "notification-token",
		})
		elapsed := time.Since(start)

		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("error = %v, want a timeout", err)
		}
		if elapsed != BackchannelAuthenticationNotificationTimeout {
			t.Fatalf("elapsed = %v, want %v", elapsed, BackchannelAuthenticationNotificationTimeout)
		}
		if n := <-received; n == 0 {
			t.Fatal("endpoint received no request")
		}
	})
}

// pipeTransport returns a transport whose connections go to an in-memory
// endpoint run by serve, and a counter of the connections it dialed. Those of
// an https URL carry plain HTTP.
func pipeTransport(serve func(net.Conn)) (*http.Transport, *atomic.Int32) {
	dials := new(atomic.Int32)
	return &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				serve(serverConn)
			}()
			return clientConn, nil
		},
	}, dials
}

// An injected client without a timeout does not keep a notification alive
// past its context: canceling it while the endpoint hangs ends Notify with
// context.Canceled (DW-537). Inside the bubble a Notify that ignored the
// context would leave every goroutine durably blocked, which fails the test
// at once instead of hanging it.
func TestBackchannelAuthenticationNotificationServiceCanceledInFlight(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		received := make(chan string, 1)
		transport, _ := pipeTransport(func(conn net.Conn) {
			r, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				received <- "read request: " + err.Error()
				return
			}
			body, _ := io.ReadAll(r.Body)
			received <- string(body)
			// The whole request has been read: cancel the notification and
			// hang until the client gives up the connection.
			cancel()
			_, _ = io.Copy(io.Discard, conn)
		})
		defer transport.CloseIdleConnections()
		service := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport})

		err := service.Notify(ctx, &models.BackchannelAuthenticationRequest{
			RequestId:                  "auth-request-id",
			DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
			ClientNotificationEndpoint: "https://client.example/notify",
			ClientNotificationToken:    "notification-token",
		})

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if got := <-received; got != `{"auth_req_id":"auth-request-id"}` {
			t.Fatalf("endpoint received %q, want the notification body", got)
		}
	})
}

// A context that is already canceled sends no notification at all.
func TestBackchannelAuthenticationNotificationServiceCanceledBeforeSend(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var served atomic.Int32
		transport, dials := pipeTransport(func(conn net.Conn) {
			served.Add(1)
			_, _ = io.Copy(io.Discard, conn)
		})
		defer transport.CloseIdleConnections()
		service := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport})

		err := service.Notify(ctx, &models.BackchannelAuthenticationRequest{
			RequestId:                  "auth-request-id",
			DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
			ClientNotificationEndpoint: "https://client.example/notify",
			ClientNotificationToken:    "notification-token",
		})
		synctest.Wait()

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if dials.Load() != 0 || served.Load() != 0 {
			t.Fatalf("dials = %d, served = %d; want no request sent", dials.Load(), served.Load())
		}
	})
}

// A nil request sends no notification and is not an error.
func TestBackchannelAuthenticationNotificationServiceNilRequest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		transport, dials := pipeTransport(func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		})
		defer transport.CloseIdleConnections()
		service := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport})

		if err := service.Notify(t.Context(), nil); err != nil {
			t.Fatalf("notify: %v", err)
		}
		synctest.Wait()
		if n := dials.Load(); n != 0 {
			t.Fatalf("dials = %d, want no request sent", n)
		}
	})
}

// pingRequest is a request whose notification can be sent.
func pingRequest(change func(*models.BackchannelAuthenticationRequest)) *models.BackchannelAuthenticationRequest {
	request := &models.BackchannelAuthenticationRequest{
		RequestId:                  "auth-request-id",
		DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
		ClientNotificationEndpoint: "https://client.example/notify?tenant=hidden-tenant",
		ClientNotificationToken:    "notification-token",
	}
	if change != nil {
		change(request)
	}
	return request
}

// answeringTransport answers every request with respond and counts them.
type answeringTransport struct {
	calls   atomic.Int32
	respond func(*http.Request) (*http.Response, error)
}

func (a *answeringTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	a.calls.Add(1)
	if a.respond != nil {
		return a.respond(r)
	}
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

func TestNotifySendsOnlyPingRequests(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		request *models.BackchannelAuthenticationRequest
		calls   int32
	}{
		"nil":  {nil, 0},
		"ping": {pingRequest(nil), 1},
		"poll": {pingRequest(func(r *models.BackchannelAuthenticationRequest) {
			r.DeliveryMode = wicket.BackchannelTokenDeliveryModesPoll
		}), 0},
		"push": {pingRequest(func(r *models.BackchannelAuthenticationRequest) {
			r.DeliveryMode = wicket.BackchannelTokenDeliveryModesPush
		}), 0},
		"no mode": {pingRequest(func(r *models.BackchannelAuthenticationRequest) { r.DeliveryMode = "" }), 0},
	} {
		transport := &answeringTransport{}
		service := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport})
		if err := service.Notify(t.Context(), tc.request); err != nil {
			t.Errorf("%s: notify: %v", name, err)
		}
		if got := transport.calls.Load(); got != tc.calls {
			t.Errorf("%s: requests = %d, want %d", name, got, tc.calls)
		}
	}
}

// The deadline applies to a client without a timeout, and a shorter timeout of
// the client or deadline of the caller applies first.
func TestNotifyDeadlineAppliesToInjectedClient(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		client, caller, want time.Duration
	}{
		"no timeout":             {0, 0, BackchannelAuthenticationNotificationTimeout},
		"longer client timeout":  {time.Minute, 0, BackchannelAuthenticationNotificationTimeout},
		"shorter client timeout": {time.Second, 0, time.Second},
		"shorter caller timeout": {time.Minute, 2 * time.Second, 2 * time.Second},
		"longer caller timeout":  {0, time.Minute, BackchannelAuthenticationNotificationTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				transport := &answeringTransport{respond: func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}}
				ctx := context.Background()
				if tc.caller > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.caller)
					defer cancel()
				}
				// A caller that never gives up fails the test instead of
				// hanging it.
				ctx, cancel := context.WithTimeout(ctx, time.Hour)
				defer cancel()
				start := time.Now()

				err := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport, Timeout: tc.client}).Notify(ctx, pingRequest(nil))

				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					t.Fatalf("error = %v, want a timeout", err)
				}
				if elapsed := time.Since(start); elapsed != tc.want {
					t.Fatalf("elapsed = %v, want %v", elapsed, tc.want)
				}
			})
		})
	}
}

func TestNotifyRefusesInvalidRecord(t *testing.T) {
	t.Parallel()

	token := func(value string) func(*models.BackchannelAuthenticationRequest) {
		return func(r *models.BackchannelAuthenticationRequest) { r.ClientNotificationToken = value }
	}
	endpoint := func(value string) func(*models.BackchannelAuthenticationRequest) {
		return func(r *models.BackchannelAuthenticationRequest) { r.ClientNotificationEndpoint = value }
	}
	for name, change := range map[string]func(*models.BackchannelAuthenticationRequest){
		"no token":          token(""),
		"token with space":  token("secret token"),
		"token too long":    token(strings.Repeat("a", 1025)),
		"no endpoint":       endpoint(""),
		"http endpoint":     endpoint("http://client.example/hidden-path"),
		"relative endpoint": endpoint("/hidden-path"),
	} {
		transport := &answeringTransport{}
		request := pingRequest(change)
		err := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport}).Notify(t.Context(), request)
		if err == nil {
			t.Errorf("%s: error = nil, want an error", name)
			continue
		}
		if transport.calls.Load() != 0 {
			t.Errorf("%s: the notification was sent", name)
		}
		for _, secret := range []string{request.RequestId, request.ClientNotificationToken, "hidden-path"} {
			if secret != "" && strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error %q carries %q", name, err, secret)
			}
		}
	}
}

func TestNotifyErrorIsRedacted(t *testing.T) {
	t.Parallel()

	refused := errors.New("connect: connection refused")
	for name, cause := range map[string]error{
		"canceled": context.Canceled,
		"refused":  refused,
	} {
		transport := &answeringTransport{respond: func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("dial tcp 127.0.0.1:1: %s auth-request-id %s at client.example%s, path %s, %s (tenant hidden-tenant): %w",
				r.URL, r.Header.Get("Authorization"), r.URL.RequestURI(), r.URL.Path, r.URL.RawQuery, cause)
		}}
		err := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport}).Notify(t.Context(), pingRequest(nil))
		if !errors.Is(err, cause) {
			t.Fatalf("%s: error = %v, want the cause", name, err)
		}
		for _, secret := range []string{"auth-request-id", "notification-token", "/notify", "tenant=", "hidden-tenant"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error %q carries %q", name, err, secret)
			}
		}
		for _, kept := range []string{"dial tcp 127.0.0.1:1:", "client.example", cause.Error()} {
			if !strings.Contains(err.Error(), kept) {
				t.Errorf("%s: error %q lost %q", name, err, kept)
			}
		}
	}
}

// The host and port stay readable even when a query value is part of them.
func TestNotifyErrorKeepsTheHost(t *testing.T) {
	t.Parallel()

	transport := &answeringTransport{respond: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("lookup client7.example: no such host")
	}}
	err := NewBackchannelAuthenticationNotificationService(&http.Client{Transport: transport}).Notify(t.Context(), pingRequest(func(r *models.BackchannelAuthenticationRequest) {
		r.ClientNotificationEndpoint = "https://client7.example/?version=7"
	}))
	if err == nil || err.Error() != "lookup client7.example: no such host" {
		t.Fatalf("error = %v", err)
	}
}

// Overlapping secrets leave no remainder of the longer one behind, and empty
// ones are not replaced.
func TestRedactBackchannelAuthenticationNotificationError(t *testing.T) {
	t.Parallel()

	got := redactBackchannelAuthenticationNotificationError(errors.New("a red-long b red c"), &models.BackchannelAuthenticationRequest{
		RequestId:               "red",
		ClientNotificationToken: "red-long",
	})
	if got.Error() != "a [redacted] b [redacted] c" {
		t.Fatalf("text = %q", got)
	}
}
