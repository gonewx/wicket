// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// interruptedBody lets something happen before each read.
type interruptedBody struct {
	io.ReadCloser
	interrupt func()
}

func (b interruptedBody) Read(p []byte) (int, error) {
	b.interrupt()
	return b.ReadCloser.Read(p)
}

// A context that ends is reported by its sentinel, whether the response has
// begun or not and whether the context was given a cause or not.
func TestContextEndsDuringACall(t *testing.T) {
	t.Parallel()

	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Answer") != "" {
			_ = http.NewResponseController(w).Flush()
		}
		<-r.Context().Done()
		// Returning would complete the response, which may reach the client
		// before the end of its context does.
		panic(http.ErrAbortHandler)
	})

	const timeout = 200 * time.Millisecond
	cause := errors.New("the host's reason")
	contexts := map[string]struct {
		start func() (context.Context, func())
		want  error
	}{
		"cancel": {func() (context.Context, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			return ctx, cancel
		}, context.Canceled},
		"cancel with a cause": {func() (context.Context, func()) {
			ctx, cancel := context.WithCancelCause(context.Background())
			return ctx, func() { cancel(cause) }
		}, context.Canceled},
		"timeout": {func() (context.Context, func()) {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			context.AfterFunc(ctx, cancel)
			return ctx, func() {}
		}, context.DeadlineExceeded},
		"timeout with a cause": {func() (context.Context, func()) {
			ctx, cancel := context.WithTimeoutCause(context.Background(), timeout, cause)
			context.AfterFunc(ctx, cancel)
			return ctx, func() {}
		}, context.DeadlineExceeded},
	}
	calls := map[string]func(context.Context, Client) error{
		"Verify":  func(ctx context.Context, c Client) error { _, err := c.Verify(ctx, testCode); return err },
		"Refresh": func(ctx context.Context, c Client) error { _, err := c.Refresh(ctx, "refresh-token"); return err },
		"UserInfo": func(ctx context.Context, c Client) error {
			_, err := c.UserInfo(ctx, "access-token", "openid")
			return err
		},
	}
	for callName, call := range calls {
		for ctxName, tc := range contexts {
			for _, reading := range []bool{false, true} {
				phase := "before the response"
				if reading {
					phase = "while it is read"
				}
				t.Run(callName+"/"+ctxName+"/"+phase, func(t *testing.T) {
					t.Parallel()
					// In a bubble time stands still during a computation, so a slow
					// machine does not let a timeout end before the response begins.
					synctest.Test(t, func(t *testing.T) {
						srv := httptest.NewTestServer(t, answer)
						network := srv.Client().Transport
						ctx, end := tc.start()
						defer end()
						began := false
						transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
							if !reading {
								time.AfterFunc(timeout/4, end)
								return network.RoundTrip(r)
							}
							r = r.Clone(r.Context())
							r.Header.Set("Answer", "yes")
							resp, err := network.RoundTrip(r)
							if err == nil {
								resp.Body = interruptedBody{resp.Body, func() {
									began = true
									end()
									<-ctx.Done()
								}}
							}
							return resp, err
						})
						c, err := NewClient(Config{
							AppID: "app", AppSecret: testSecret, HTTPClient: &http.Client{Transport: transport},
							Endpoint: srv.URL, RefreshEndpoint: srv.URL, UserInfoEndpoint: srv.URL,
						})
						if err != nil {
							t.Fatal(err)
						}
						err = call(ctx, c)
						if began != reading {
							t.Fatalf("the response was read: %v, want %v (error %v)", began, reading, err)
						}
						for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded} {
							if errors.Is(err, sentinel) != (sentinel == tc.want) {
								t.Errorf("error %v, want only %v", err, tc.want)
							}
						}
						if errors.Is(err, ErrRetryable) != (tc.want == context.DeadlineExceeded) {
							t.Errorf("error %v, want it retryable only after a deadline", err)
						}
					})
				})
			}
		}
	}
}

// The timeout of the client is not known to the context.
func TestClientTimeoutWhileTheResponseIsRead(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	v, err := NewVerifier(Config{AppID: "app", AppSecret: testSecret, Endpoint: srv.URL, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), testCode); !errors.Is(err, ErrRetryable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Verify = %v, want ErrRetryable and context.DeadlineExceeded", err)
	}
}
