// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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
					ClientNotificationEndpoint: endpoint,
					ClientNotificationToken:    "notification-token",
				}
			},
			wantCall: true,
		},
		{
			name:       "skips empty endpoint",
			statusCode: http.StatusNoContent,
			request: func(string) *models.BackchannelAuthenticationRequest {
				return &models.BackchannelAuthenticationRequest{RequestId: "auth-request-id"}
			},
		},
		{
			name:       "returns error for failed notification endpoint",
			statusCode: http.StatusBadGateway,
			request: func(endpoint string) *models.BackchannelAuthenticationRequest {
				return &models.BackchannelAuthenticationRequest{
					RequestId:                  "auth-request-id",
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
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if tt.wantErr && err.Error() != "backchannel authentication notification failed" {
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

// newRedirectingNotificationServer answers /notify with statusCode and a
// Location on the same host, where the Go default policy keeps the
// Authorization header, and any other path with 204. The returned function
// closes the server and returns the requests it received.
func newRedirectingNotificationServer(t *testing.T, statusCode int) (string, func() []notificationRequest) {
	t.Helper()

	var mu sync.Mutex
	var requests []notificationRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	return server.URL + "/notify", func() []notificationRequest {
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

			endpoint, received := newRedirectingNotificationServer(t, tt.statusCode)
			err := NewBackchannelAuthenticationNotificationService(nil).Notify(t.Context(), &models.BackchannelAuthenticationRequest{
				RequestId:                  "auth-request-id",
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

func TestBackchannelAuthenticationNotificationServiceInjectedClientFollowsRedirect(t *testing.T) {
	t.Parallel()

	endpoint, received := newRedirectingNotificationServer(t, http.StatusTemporaryRedirect)
	err := NewBackchannelAuthenticationNotificationService(&http.Client{Timeout: time.Minute}).Notify(t.Context(), &models.BackchannelAuthenticationRequest{
		RequestId:                  "auth-request-id",
		ClientNotificationEndpoint: endpoint,
		ClientNotificationToken:    "notification-token",
	})
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	want := []notificationRequest{
		{http.MethodPost, "/notify", "Bearer notification-token", `{"auth_req_id":"auth-request-id"}`},
		{http.MethodPost, "/target", "Bearer notification-token", `{"auth_req_id":"auth-request-id"}`},
	}
	if got := received(); !slices.Equal(got, want) {
		t.Fatalf("requests = %+v, want %+v", got, want)
	}
}

func TestBackchannelAuthenticationNotificationServiceKeepsInjectedClient(t *testing.T) {
	t.Parallel()

	for _, timeout := range []time.Duration{0, time.Minute} {
		injected := &http.Client{Timeout: timeout}
		service := NewBackchannelAuthenticationNotificationService(injected)
		if service.client != injected {
			t.Fatalf("timeout %v: client was replaced", timeout)
		}
		if injected.Timeout != timeout || injected.Transport != nil || injected.CheckRedirect != nil || injected.Jar != nil {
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
			DialContext: func(context.Context, string, string) (net.Conn, error) {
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
			ClientNotificationEndpoint: "http://client.example/notify",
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
// endpoint run by serve, and a counter of the connections it dialed.
func pipeTransport(serve func(net.Conn)) (*http.Transport, *atomic.Int32) {
	dials := new(atomic.Int32)
	return &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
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
			ClientNotificationEndpoint: "http://client.example/notify",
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
			ClientNotificationEndpoint: "http://client.example/notify",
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
