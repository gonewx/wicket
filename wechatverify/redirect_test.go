// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestVerifierNeverFollowsRedirects checks that a redirect fails each of the
// three calls as a malformed response, with the client the package builds and
// with one the host supplies, and that the host's client stays as it was.
//
// It does not run in parallel: other tests of the package close servers, which
// closes connections of the shared default transport and frees ports for reuse.
func TestVerifierNeverFollowsRedirects(t *testing.T) {

	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = io.WriteString(w, fixtureSuccessWithUnionID)
	}))
	t.Cleanup(target.Close)

	calls := map[string]func(Client) error{
		"exchange": func(c Client) error { _, err := c.Verify(context.Background(), testCode); return err },
		"refresh":  func(c Client) error { _, err := c.Refresh(context.Background(), "refresh-token-value"); return err },
		"userinfo": func(c Client) error {
			_, err := c.UserInfo(context.Background(), "access-token-value", "openid")
			return err
		},
	}
	locations := map[string]string{
		"valid location":     target.URL + "/elsewhere",
		"malformed location": "http://not a host/%zz",
	}

	for callName, call := range calls {
		for locationName, location := range locations {
			for _, supplied := range []bool{false, true} {
				name := callName + ", " + locationName + ", own client"
				if supplied {
					name = callName + ", " + locationName + ", client of the host"
				}
				t.Run(name, func(t *testing.T) {
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Location", location)
						w.WriteHeader(http.StatusTemporaryRedirect)
					}))
					t.Cleanup(srv.Close)

					cfg := Config{
						AppID: testAppID, AppSecret: testSecret,
						Endpoint: srv.URL, RefreshEndpoint: srv.URL, UserInfoEndpoint: srv.URL,
					}
					var asked atomic.Int32
					host := &http.Client{
						Timeout:       time.Minute,
						CheckRedirect: func(*http.Request, []*http.Request) error { asked.Add(1); return nil },
					}
					if supplied {
						cfg.HTTPClient = host
					}
					client, err := NewClient(cfg)
					if err != nil {
						t.Fatalf("NewClient returned an unexpected error: %v", err)
					}

					err = call(client)
					if err == nil {
						t.Fatal("the call succeeded")
					}
					if !errors.Is(err, ErrMalformedResponse) || errors.Is(err, ErrRetryable) {
						t.Errorf("error = %v, want only %v", err, ErrMalformedResponse)
					}
					if host.Transport != nil || host.CheckRedirect == nil || host.Timeout != time.Minute || asked.Load() != 0 {
						t.Errorf("the client of the host changed or its CheckRedirect was called %d times", asked.Load())
					}
					for _, part := range []string{"Location", location, url.QueryEscape(testSecret), testSecret} {
						if strings.Contains(err.Error(), part) {
							t.Errorf("error %q contains %q", err, part)
						}
					}
				})
			}
		}
	}
	t.Cleanup(func() {
		if n := followed.Load(); n != 0 {
			t.Errorf("the target of the redirect got %d requests", n)
		}
	})
}
