// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/trustedproxy"
)

const redirectUriAllProxyHeaders = config_options.TrustedProxyHeaderXForwardedProto |
	config_options.TrustedProxyHeaderXForwardedHost |
	config_options.TrustedProxyHeaderForwardedProto |
	config_options.TrustedProxyHeaderForwardedHost

// TestBuildRedirectUriFollowsTrustedProxy checks that the absolute redirect
// URI of a handler derives its scheme and host from the trusted proxy options
// carried by the request context, and from the request itself otherwise.
func TestBuildRedirectUriFollowsTrustedProxy(t *testing.T) {
	t.Parallel()

	trusted := &config_options.TrustedProxyOptions{Networks: []string{"10.0.0.0/8"}, Headers: redirectUriAllProxyHeaders}
	untrusted := &config_options.TrustedProxyOptions{Networks: []string{"192.168.0.0/16"}, Headers: redirectUriAllProxyHeaders}
	noHeaders := &config_options.TrustedProxyOptions{Networks: []string{"10.0.0.0/8"}}
	noValidNetwork := &config_options.TrustedProxyOptions{Networks: []string{"not-a-network", " "}, Headers: redirectUriAllProxyHeaders}

	forwardedHeaders := map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "id.example"}

	cases := map[string]struct {
		proxy    *config_options.TrustedProxyOptions
		tls      bool
		headers  map[string]string
		pathBase string
		want     string
	}{
		"no options": {
			headers: forwardedHeaders,
			want:    "http://internal:8080/signin-ext",
		},
		"no options tls": {
			tls:     true,
			headers: forwardedHeaders,
			want:    "https://internal:8080/signin-ext",
		},
		"trusted forwards proto and host": {
			proxy:   trusted,
			headers: forwardedHeaders,
			want:    "https://id.example/signin-ext",
		},
		"trusted forwards proto only": {
			proxy:   trusted,
			headers: map[string]string{"X-Forwarded-Proto": "https"},
			want:    "https://internal:8080/signin-ext",
		},
		"trusted forwards http over tls": {
			proxy:   trusted,
			tls:     true,
			headers: map[string]string{"X-Forwarded-Proto": "http"},
			want:    "http://internal:8080/signin-ext",
		},
		"trusted forwarded header": {
			proxy:   trusted,
			headers: map[string]string{"Forwarded": `proto=https;host="id.example:8443"`},
			want:    "https://id.example:8443/signin-ext",
		},
		"untrusted peer": {
			proxy:   untrusted,
			headers: forwardedHeaders,
			want:    "http://internal:8080/signin-ext",
		},
		"options off without headers": {
			proxy:   noHeaders,
			headers: forwardedHeaders,
			want:    "http://internal:8080/signin-ext",
		},
		"options off without valid network": {
			proxy:   noValidNetwork,
			headers: forwardedHeaders,
			want:    "http://internal:8080/signin-ext",
		},
		"path base without options": {
			headers:  forwardedHeaders,
			pathBase: "/base",
			want:     "http://internal:8080/base/signin-ext",
		},
		"path base trusted": {
			proxy:    trusted,
			headers:  forwardedHeaders,
			pathBase: "/base",
			want:     "https://id.example/base/signin-ext",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodGet, "http://internal:8080/challenge", nil)
			req.Host = "internal:8080"
			req.RemoteAddr = "10.1.2.3:4567"
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			} else {
				req.TLS = nil
			}
			for key, value := range tc.headers {
				req.Header.Set(key, value)
			}
			ctx := req.Context()
			if tc.proxy != nil {
				ctx = trustedproxy.WithOptions(ctx, tc.proxy)
			}
			if tc.pathBase != "" {
				feature := NewFeature()
				feature.SetOriginalPathBase(tc.pathBase)
				ctx = ContextWithFeature(ctx, feature)
			}

			h := &Handler[*RemoteOptions]{Options: NewRemoteOptions()}
			h.request = req.WithContext(ctx)
			h.response = httptest.NewRecorder()

			require.Equal(t, tc.want, h.BuildRedirectUri("/signin-ext"))
		})
	}
}
