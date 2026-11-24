// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package discovery

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/google"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/hosting"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

// redirectUriGoogleOptionsMonitor serves one fixed set of Google options.
type redirectUriGoogleOptionsMonitor struct {
	opts *google.Options
}

func (m redirectUriGoogleOptionsMonitor) CurrentValue() (*google.Options, error) { return m.opts, nil }

func (m redirectUriGoogleOptionsMonitor) Get(string) (*google.Options, error) { return m.opts, nil }

// redirectUriFixedClock pins the handler time source.
type redirectUriFixedClock struct{}

func (redirectUriFixedClock) Now() time.Time { return time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC) }

// redirectUriTokenStub stands in for the Google token endpoint on the
// backchannel: it records the redirect_uri of each code exchange and refuses
// the code, so the callback stops before any user information request.
type redirectUriTokenStub struct {
	mu           sync.Mutex
	redirectUris []string
}

func (s *redirectUriTokenStub) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.ParseForm(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.redirectUris = append(s.redirectUris, req.PostForm.Get("redirect_uri"))
	s.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusBadRequest,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)),
		Request:    req,
	}, nil
}

func (s *redirectUriTokenStub) posted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.redirectUris...)
}

func newRedirectUriGoogleOptions(t *testing.T, backchannel http.RoundTripper) *google.Options {
	t.Helper()
	opts := google.NewOptions()
	opts.SetClientId("test-client-id")
	opts.SetClientSecret("test-client-secret")
	opts.SetBackchannelHttpHandler(backchannel)
	postConfigure := oauthcore.NewPostConfigureOptions[*google.Options](svcimpl.NewDataProtectionProvider())
	require.NoError(t, postConfigure.PostConfigure(google.AuthenticationScheme, opts))
	return opts
}

// TestTrustedProxyExternalRedirectUri challenges a Google handler served
// behind hosting.ScopeMiddleware over the pipeline root, through a request a
// TLS terminating proxy would forward, and checks that the redirect_uri sent
// to the identity provider and the Secure flag of the correlation cookie
// written on the same response follow the same trusted proxy decision. It
// then drives the callback through the same server with the same headers and
// checks that the code exchange posts the same redirect_uri.
func TestTrustedProxyExternalRedirectUri(t *testing.T) {
	for _, c := range trustedProxyCookieCases {
		t.Run(c.name, func(t *testing.T) {
			a := require.New(t)
			pipeline := newDiscoveryPipeline()
			t.Cleanup(pipeline.TestServer.Close)
			c.configure(pipeline)

			tokenStub := &redirectUriTokenStub{}
			opts := newRedirectUriGoogleOptions(t, tokenStub)
			server := httptest.NewServer(hosting.ScopeMiddleware(pipeline.Root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler := google.NewHandler(redirectUriGoogleOptionsMonitor{opts: opts}, slog.Default(), redirectUriFixedClock{})
				if err := handler.Initialize(r, w, &auth.Scheme{Name: google.AuthenticationScheme, HandlerType: "GoogleHandler"}); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				if r.URL.Path == opts.CallbackPath() {
					// The refused code fails the callback; only the posted
					// redirect_uri matters here.
					_, _ = handler.HandleRequest()
					return
				}
				if err := handler.Challenge(auth.NewProperties()); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
			})))
			t.Cleanup(server.Close)
			serverUrl, err := url.Parse(server.URL)
			a.NoError(err)

			request, err := http.NewRequest(http.MethodGet, server.URL+"/challenge", nil)
			a.NoError(err)
			request.Header.Set("X-Forwarded-Proto", "https")
			request.Header.Set("X-Forwarded-Host", "id.example")
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			response, err := client.Do(request)
			a.NoError(err)
			_ = response.Body.Close()
			a.Equal(http.StatusFound, response.StatusCode)

			location, err := url.Parse(response.Header.Get("Location"))
			a.NoError(err, "Location = %q", response.Header.Get("Location"))
			redirectUri := location.Query().Get("redirect_uri")
			want := "http://" + serverUrl.Host + "/signin-google"
			if c.wantSecure {
				want = "https://id.example/signin-google"
			}
			a.Equal(want, redirectUri)

			var correlation []*http.Cookie
			for _, cookie := range response.Cookies() {
				if strings.HasPrefix(cookie.Name, authcore.CorrelationPrefix) {
					correlation = append(correlation, cookie)
				}
			}
			a.Len(correlation, 1, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
			a.Equal(c.wantSecure, correlation[0].Secure, "Set-Cookie = %q", response.Header.Values("Set-Cookie"))
			a.Equal(strings.HasPrefix(redirectUri, "https://"), correlation[0].Secure)

			callback, err := http.NewRequest(http.MethodGet, server.URL+"/signin-google?"+url.Values{
				"code":  {"auth-code"},
				"state": {location.Query().Get("state")},
			}.Encode(), nil)
			a.NoError(err)
			callback.Header.Set("X-Forwarded-Proto", "https")
			callback.Header.Set("X-Forwarded-Host", "id.example")
			callback.AddCookie(&http.Cookie{Name: correlation[0].Name, Value: correlation[0].Value})
			response, err = client.Do(callback)
			a.NoError(err)
			_ = response.Body.Close()

			a.Equal([]string{redirectUri}, tokenStub.posted(), "code exchange redirect_uri")
		})
	}
}
