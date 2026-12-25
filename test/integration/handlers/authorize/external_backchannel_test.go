// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth/facebook"
)

// TestFacebookUserInformationFailureKeepsTokenOutOfLogs lets the requests to
// the provider fail in every way they can, with all log records kept.
func TestFacebookUserInformationFailureKeepsTokenOutOfLogs(t *testing.T) {
	t.Parallel()

	mac := hmac.New(sha256.New, []byte(upstreamSecret))
	mac.Write([]byte(upstreamToken))
	proof := hex.EncodeToString(mac.Sum(nil))

	redirect := func(status int, location string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", location)
			w.WriteHeader(status)
		}
	}
	userRequest := func(fail func(*http.Request) error) func(*http.Request) error {
		return func(r *http.Request) error {
			if r.Method == http.MethodPost {
				return nil
			}
			return fail(r)
		}
	}
	tests := map[string]struct {
		upstream *upstream
		want     string
	}{
		"user information, redirect": {
			upstream: &upstream{user: redirect(http.StatusFound, "https://"+elsewhereHost+"/me")},
			want:     "facebook: retrieving user information failed with status 302",
		},
		"user information, malformed redirect": {
			upstream: &upstream{user: redirect(http.StatusFound, "http://not a host/%zz?access_token="+upstreamToken)},
			want:     "facebook: retrieving user information failed with status 302",
		},
		"user information, disconnected": {
			upstream: &upstream{fail: userRequest(func(*http.Request) error { return io.EOF })},
			want:     "facebook: retrieving user information: EOF",
		},
		"user information, transport names the address": {
			upstream: &upstream{fail: userRequest(func(r *http.Request) error { return fmt.Errorf("GET %s failed", r.URL) })},
			want:     "facebook: retrieving user information: backchannel request failed (*errors.errorString)",
		},
		"user information, error status": {
			upstream: &upstream{user: func(w http.ResponseWriter, r *http.Request) { http.Error(w, r.URL.String(), http.StatusBadRequest) }},
			want:     "facebook: retrieving user information failed with status 400",
		},
		"token, redirect": {
			upstream: &upstream{token: redirect(http.StatusTemporaryRedirect, "https://"+elsewhereHost+"/token")},
			want:     "OAuth token endpoint failure: Status: 307 Temporary Redirect;Headers: ;Body: ;",
		},
		"token, error that repeats the request": {
			upstream: &upstream{token: func(w http.ResponseWriter, r *http.Request) {
				form, _ := io.ReadAll(r.Body)
				w.Header().Set("X-Request", string(form))
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"error":{"message":%q}}`, form)
			}},
			want: "OAuth token endpoint failure: Status: 400 Bad Request;Headers: ;Body: ;",
		},
		"token, transport names the form": {
			upstream: &upstream{fail: func(r *http.Request) error {
				form, _ := io.ReadAll(r.Body)
				return errors.New(string(form))
			}},
			want: "backchannel request failed (*errors.errorString)",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inExternalBubble(t, externalOptions{upstream: tc.upstream}, func(t *testing.T, s *externalScene) {
				failure := s.requireFailure(s.callback(stateOf(s.challenge("/"))))
				require.EqualError(t, failure, tc.want)
				require.Zero(t, s.upstream.elsewhere, "requests sent elsewhere")
				logged := s.logs.everything()
				require.Contains(t, logged, "request-handler processing failed")
				for _, credential := range []string{upstreamToken, proof, upstreamSecret, upstreamCode} {
					require.NotContains(t, logged, credential)
					require.NotContains(t, failure.Error(), credential)
				}
			})
		})
	}
}

// cutOff is a transport whose user information responses break off with an
// error that names the address.
type cutOff struct{ next http.RoundTripper }

func (c cutOff) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := c.next.RoundTrip(r)
	if err == nil && r.Method == http.MethodGet {
		reader, writer := io.Pipe()
		_ = writer.CloseWithError(fmt.Errorf("reading %s", r.URL))
		response.Body = reader
	}
	return response, err
}

func TestFacebookUserInformationBodyKeepsTokenOutOfLogs(t *testing.T) {
	t.Parallel()
	o := externalOptions{options: func(o *facebook.Options) { o.SetBackchannelHttpHandler(cutOff{&upstream{}}) }}
	inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
		failure := s.requireFailure(s.callback(stateOf(s.challenge("/"))))
		require.EqualError(t, failure, "facebook: reading user information: backchannel request failed (*errors.errorString)")
		require.NotContains(t, s.logs.everything(), upstreamToken)
	})
}

// TestExternalLoginStopsWithTheBrowser goes over real connections: the
// provider sees its request end when the browser closes its own.
func TestExternalLoginStopsWithTheBrowser(t *testing.T) {
	t.Parallel()

	for _, stage := range []string{"token", "user information"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()

			arrived, ended := make(chan struct{}), make(chan struct{})
			hang := func(r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				close(arrived)
				<-r.Context().Done()
				close(ended)
			}
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (r.Method == http.MethodPost) == (stage == "token") {
					hang(r)
					return
				}
				_, _ = io.WriteString(w, `{"access_token":"`+upstreamToken+`"}`)
			}))
			defer provider.Close()

			s := newExternalScene(t, externalOptions{options: func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(&http.Transport{})
				o.SetTokenEndpoint(provider.URL + "/token")
				o.SetUserInformationEndpoint(provider.URL + "/me")
			}})
			front := httptest.NewServer(s.handler)
			defer front.Close()

			state := stateOf(s.challenge("/"))
			address, err := url.Parse(callbackAddress(state))
			require.NoError(t, err)
			ctx, closeBrowser := context.WithCancel(t.Context())
			defer closeBrowser()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+address.RequestURI(), nil)
			require.NoError(t, err)
			request.Header.Set("Cookie", cookieHeader(s.browser.Jar.Cookies(address)))

			answered := make(chan error, 1)
			go func() {
				response, err := front.Client().Do(request)
				if err == nil {
					_ = response.Body.Close()
				}
				answered <- err
			}()
			requireSoon(t, arrived, "the request to the provider")
			closeBrowser()
			requireSoon(t, ended, "the end of the request to the provider")
			require.ErrorIs(t, <-answered, context.Canceled)
			require.Eventually(t, func() bool { return s.lastFailure() != nil }, 10*time.Second, 5*time.Millisecond)
			require.ErrorIs(t, s.lastFailure(), context.Canceled)
			require.Zero(t, s.external.count(), "external tickets")
		})
	}
}

func cookieHeader(cookies []*http.Cookie) string {
	pairs := make([]string, len(cookies))
	for i, cookie := range cookies {
		pairs[i] = cookie.Name + "=" + cookie.Value
	}
	return strings.Join(pairs, "; ")
}

func requireSoon(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out waiting for "+what)
	}
}
