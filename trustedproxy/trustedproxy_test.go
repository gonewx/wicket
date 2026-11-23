// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package trustedproxy

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

func TestIsHTTPS(t *testing.T) {
	t.Parallel()

	trusted := &config_options.TrustedProxyOptions{
		Networks: []string{"10.0.0.0/8"},
		Headers:  config_options.TrustedProxyHeaderXForwardedProto | config_options.TrustedProxyHeaderForwardedProto,
	}
	untrusted := &config_options.TrustedProxyOptions{
		Networks: []string{"192.168.0.0/16"},
		Headers:  trusted.Headers,
	}
	hostOnly := &config_options.TrustedProxyOptions{
		Networks: trusted.Networks,
		Headers:  config_options.TrustedProxyHeaderXForwardedHost | config_options.TrustedProxyHeaderForwardedHost,
	}

	cases := []struct {
		name       string
		proxy      *config_options.TrustedProxyOptions
		tls        bool
		remoteAddr string
		header     string
		value      string
		want       bool
	}{
		{name: "nil proxy, plain, forwarded https", proxy: nil, header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "zero proxy, plain, forwarded https", proxy: config_options.NewTrustedProxyOptions(), header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "nil proxy, tls", proxy: nil, tls: true, want: true},
		{name: "trusted, x-forwarded-proto https", proxy: trusted, header: "X-Forwarded-Proto", value: "https", want: true},
		{name: "trusted, forwarded proto=https", proxy: trusted, header: "Forwarded", value: "proto=https", want: true},
		{name: "trusted, tls, forwarded http", proxy: trusted, tls: true, header: "X-Forwarded-Proto", value: "http", want: false},
		{name: "untrusted, plain, forwarded https", proxy: untrusted, header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "untrusted, tls, forwarded http", proxy: untrusted, tls: true, header: "X-Forwarded-Proto", value: "http", want: true},
		{name: "host headers only, plain, forwarded https", proxy: hostOnly, header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "host headers only, tls", proxy: hostOnly, tls: true, header: "X-Forwarded-Proto", value: "http", want: true},
		{name: "trusted, invalid value, plain", proxy: trusted, header: "X-Forwarded-Proto", value: "ftp", want: false},
		{name: "trusted, invalid value, tls", proxy: trusted, tls: true, header: "X-Forwarded-Proto", value: "ftp", want: true},
		{name: "unparsable remote addr, plain", proxy: trusted, remoteAddr: "not-an-address", header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "unparsable remote addr, tls", proxy: trusted, remoteAddr: "not-an-address", tls: true, header: "X-Forwarded-Proto", value: "http", want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
			request.RemoteAddr = "10.1.2.3:4567"
			if c.remoteAddr != "" {
				request.RemoteAddr = c.remoteAddr
			}
			if c.tls {
				request.TLS = &tls.ConnectionState{}
			}
			if c.header != "" {
				request.Header.Set(c.header, c.value)
			}

			if got := IsHTTPS(request, c.proxy); got != c.want {
				t.Fatalf("IsHTTPS = %v, want %v", got, c.want)
			}
			scheme, _ := Origin(request, c.proxy)
			if (scheme == "https") != c.want {
				t.Fatalf("Origin scheme = %q disagrees with IsHTTPS = %v", scheme, c.want)
			}
		})
	}
}

func TestOptionsContextRoundTrip(t *testing.T) {
	t.Parallel()

	proxy := &config_options.TrustedProxyOptions{Networks: []string{"10.0.0.0/8"}}
	if got := FromContext(WithOptions(context.Background(), proxy)); got != proxy {
		t.Fatalf("FromContext = %p, want %p", got, proxy)
	}
	if got := FromContext(context.Background()); got != nil {
		t.Fatalf("FromContext of an empty context = %v, want nil", got)
	}
	//nolint:staticcheck // a nil context must be tolerated.
	if got := FromContext(nil); got != nil {
		t.Fatalf("FromContext(nil) = %v, want nil", got)
	}
	//nolint:staticcheck // a nil context must be tolerated.
	if got := FromContext(WithOptions(nil, proxy)); got != proxy {
		t.Fatalf("FromContext(WithOptions(nil)) = %p, want %p", got, proxy)
	}
	if got := FromContext(WithOptions(context.Background(), nil)); got != nil {
		t.Fatalf("FromContext of stored nil = %v, want nil", got)
	}
}
