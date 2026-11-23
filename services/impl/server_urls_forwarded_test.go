// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"net/http"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

const (
	trustedPeer   = "10.0.0.5:4000"
	internalOrig  = "http://internal:8080"
	allForwarding = config_options.TrustedProxyHeaderXForwardedProto |
		config_options.TrustedProxyHeaderXForwardedHost |
		config_options.TrustedProxyHeaderForwardedProto |
		config_options.TrustedProxyHeaderForwardedHost
)

func forwardedRequest(remoteAddr string, header http.Header) *http.Request {
	request, err := http.NewRequest(http.MethodGet, "http://internal:8080/x", nil)
	if err != nil {
		panic(err)
	}
	request.Host = "internal:8080"
	request.RemoteAddr = remoteAddr
	for name, values := range header {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	return request
}

func trustedOptions(headers config_options.TrustedProxyHeaders, networks ...string) *config_options.WicketOptions {
	options := config_options.NewWicketOptions()
	if len(networks) == 0 {
		networks = []string{"10.0.0.0/8"}
	}
	options.TrustedProxy = &config_options.TrustedProxyOptions{Networks: networks, Headers: headers}
	return options
}

func fullForwardingHeaders() http.Header {
	return http.Header{
		"X-Forwarded-Proto": {"https"},
		"X-Forwarded-Host":  {"id.example"},
		"Forwarded":         {"proto=https;host=fwd.example"},
	}
}

func TestServerUrlsTrustedProxyOrigin(t *testing.T) {
	xOnly := http.Header{"X-Forwarded-Proto": {"https"}, "X-Forwarded-Host": {"id.example"}}
	cases := []struct {
		name    string
		options *config_options.WicketOptions
		remote  string
		header  http.Header
		want    string
	}{
		{"off by default", config_options.NewWicketOptions(), trustedPeer, fullForwardingHeaders(), internalOrig},
		{"nil options", nil, trustedPeer, fullForwardingHeaders(), internalOrig},
		{"nil trusted proxy", &config_options.WicketOptions{}, trustedPeer, fullForwardingHeaders(), internalOrig},
		{"networks without headers", trustedOptions(0), trustedPeer, fullForwardingHeaders(), internalOrig},
		{"headers without networks", &config_options.WicketOptions{TrustedProxy: &config_options.TrustedProxyOptions{Headers: allForwarding}}, trustedPeer, fullForwardingHeaders(), internalOrig},
		{"only invalid networks", trustedOptions(allForwarding, "bogus", "10.0.0.0/99"), trustedPeer, xOnly, internalOrig},
		{"trusted with all headers", trustedOptions(allForwarding), trustedPeer, xOnly, "https://id.example"},
		{"untrusted peer", trustedOptions(allForwarding), "192.0.2.9:1", xOnly, internalOrig},
		{"empty peer", trustedOptions(allForwarding), "", xOnly, internalOrig},
		{"unparsable peer", trustedOptions(allForwarding), "garbage", xOnly, internalOrig},
		{"bare ip peer", trustedOptions(allForwarding), "10.0.0.5", xOnly, "https://id.example"},
		{"only x-forwarded-proto declared", trustedOptions(config_options.TrustedProxyHeaderXForwardedProto), trustedPeer, xOnly, "https://internal:8080"},
		{"only x-forwarded-host declared", trustedOptions(config_options.TrustedProxyHeaderXForwardedHost), trustedPeer, xOnly, "http://id.example"},
		{"forwarded not declared is not read", trustedOptions(config_options.TrustedProxyHeaderXForwardedProto), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=a.example"}}, internalOrig},
		{"forwarded first", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=a.example"}, "X-Forwarded-Host": {"b.example"}}, "https://a.example"},
		{"forwarded without host falls back", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https"}, "X-Forwarded-Host": {"b.example"}}, "https://b.example"},
		{"rightmost values", trustedOptions(allForwarding), trustedPeer,
			http.Header{
				"X-Forwarded-Proto": {"http, https"},
				"Forwarded":         {`proto=http;host=evil, proto=https;host="id.example:8443"`},
			}, "https://id.example:8443"},
		{"rightmost x-forwarded item", trustedOptions(config_options.TrustedProxyHeaderXForwardedProto | config_options.TrustedProxyHeaderXForwardedHost), trustedPeer,
			http.Header{"X-Forwarded-Proto": {"http", "https, "}, "X-Forwarded-Host": {"evil, ", " id.example "}}, "https://id.example"},
		{"invalid rightmost x-forwarded item does not look left", trustedOptions(config_options.TrustedProxyHeaderXForwardedHost), trustedPeer,
			http.Header{"X-Forwarded-Host": {"id.example, a/b"}}, internalOrig},
		{"multiple forwarded lines", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"host=evil", "host=id.example"}}, "http://id.example"},
		{"case and quotes", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {`Proto="HTTPS";HOST="[2001:db8::1]:8443"`}}, "https://[2001:db8::1]:8443"},
		{"separators inside quotes", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {`for="a,b;c";proto=https`}}, "https://internal:8080"},
		{"escaped quote", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {`for="a\"b";proto="ht\tps"`}}, "https://internal:8080"},
		{"pair without value", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host"}, "X-Forwarded-Host": {"b.example"}}, "http://b.example"},
		{"unterminated quote", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {`proto=https;host="a.example`}, "X-Forwarded-Proto": {"https"}}, "https://internal:8080"},
		{"syntax error falls back to request", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host"}}, internalOrig},
		{"syntax error elsewhere in the list", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"for=a b, proto=https"}}, internalOrig},
		{"unquoted host with port is a syntax error", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=id.example:8443"}}, internalOrig},
		{"repeated parameter", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;proto=http"}}, internalOrig},
		{"repeated parameter differing in case", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;PROTO=https"}, "X-Forwarded-Proto": {"https"}}, "https://internal:8080"},
		{"white space around semicolon is a syntax error", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https; host=id.example"}}, internalOrig},
		{"white space around equals is a syntax error", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto = https"}}, internalOrig},
		{"white space around comma is allowed", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {" proto=http , proto=https;host=id.example "}}, "https://id.example"},
		{"empty forwarded elements are skipped", trustedOptions(allForwarding), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=id.example, ,"}}, "https://id.example"},
		{"ipv4-mapped peer", trustedOptions(allForwarding), "[::ffff:10.0.0.5]:1", xOnly, "https://id.example"},
		{"single ip and invalid network", trustedOptions(allForwarding, " 10.0.0.5 ", "bogus"), trustedPeer, xOnly, "https://id.example"},
		{"single ip does not cover neighbours", trustedOptions(allForwarding, "10.0.0.5"), "10.0.0.6:1", xOnly, internalOrig},
		{"ipv6 network", trustedOptions(allForwarding, "::1/128"), "[::1]:4000", xOnly, "https://id.example"},
		{"zoned link-local peer", trustedOptions(allForwarding, "fe80::/10"), "[fe80::1%eth0]:4000", xOnly, "https://id.example"},
		{"only forwarded host declared", trustedOptions(config_options.TrustedProxyHeaderForwardedHost), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=id.example"}}, "http://id.example"},
		{"only forwarded proto declared", trustedOptions(config_options.TrustedProxyHeaderForwardedProto), trustedPeer,
			http.Header{"Forwarded": {"proto=https;host=id.example"}}, "https://internal:8080"},
		{"every peer spelled out", trustedOptions(allForwarding, "0.0.0.0/0", "::/0"), "192.0.2.9:1", xOnly, "https://id.example"},
		{"scheme in upper case", trustedOptions(allForwarding), trustedPeer,
			http.Header{"X-Forwarded-Proto": {"HTTPS"}}, "https://internal:8080"},
		{"host with port", trustedOptions(allForwarding), trustedPeer,
			http.Header{"X-Forwarded-Host": {"id.example:65535"}}, "http://id.example:65535"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			urls := NewServerUrlsWithOptions(forwardedRequest(tc.remote, tc.header), tc.options)
			if got := urls.Origin(); got != tc.want {
				t.Fatalf("Origin() = %q, want %q", got, tc.want)
			}
			if got, want := urls.BaseUrl(), tc.want+"/"; got != want {
				t.Fatalf("BaseUrl() = %q, want %q", got, want)
			}
			if got, want := urls.GetWicketRelativeUrl("~/error"), tc.want+"/error"; got != want {
				t.Fatalf("GetWicketRelativeUrl(~/error) = %q, want %q", got, want)
			}
		})
	}
}

func TestServerUrlsTrustedProxyInvalidValues(t *testing.T) {
	for _, value := range []string{"ftp", "javascript", "", "https2", "http s"} {
		t.Run("proto "+value, func(t *testing.T) {
			header := http.Header{"X-Forwarded-Proto": {value}}
			if got := NewServerUrlsWithOptions(forwardedRequest(trustedPeer, header), trustedOptions(allForwarding)).Origin(); got != internalOrig {
				t.Fatalf("Origin() = %q, want %q", got, internalOrig)
			}
		})
	}
	for _, value := range []string{
		"a/b", "a@b", "a b", "a:99999", "a:0", "a:00000", "[zz]", "", "a\\b", "a?b", "a#b", "a%41", "a:", ":80",
		"a:1:2", "a:123456", "a:-1", "[2001:db8::1", "[2001:db8::1]x", "[10.0.0.1]", "[fe80::1%25eth0]",
		"2001:db8::1", "hé", "a\x01b", "a\tb",
	} {
		t.Run("host "+value, func(t *testing.T) {
			header := http.Header{"X-Forwarded-Host": {value}}
			if got := NewServerUrlsWithOptions(forwardedRequest(trustedPeer, header), trustedOptions(allForwarding)).Origin(); got != internalOrig {
				t.Fatalf("Origin() = %q, want %q", got, internalOrig)
			}
		})
	}
}

func TestServerUrlsWithoutOptionsIgnoresForwarding(t *testing.T) {
	request := forwardedRequest(trustedPeer, fullForwardingHeaders())
	if got := NewServerUrls(request).Origin(); got != internalOrig {
		t.Fatalf("NewServerUrls Origin() = %q, want %q", got, internalOrig)
	}
	if got := NewServerUrlsFromAccessorWithOptions(nil, trustedOptions(allForwarding)).Origin(); got != "" {
		t.Fatalf("nil accessor Origin() = %q, want empty", got)
	}
}

func TestIssuerNameServiceTrustedProxy(t *testing.T) {
	request := forwardedRequest(trustedPeer, http.Header{"X-Forwarded-Proto": {"https"}, "X-Forwarded-Host": {"id.example"}})

	svc := NewIssuerNameService(trustedOptions(allForwarding))
	svc.Init(request)
	if got := svc.GetCurrent(); got != "https://id.example" {
		t.Fatalf("GetCurrent() = %q", got)
	}

	configured := trustedOptions(allForwarding)
	configured.IssuerUri = "https://issuer.example/"
	svc = NewIssuerNameService(configured)
	svc.Init(request)
	if got := svc.GetCurrent(); got != "https://issuer.example" {
		t.Fatalf("GetCurrent() with IssuerUri = %q", got)
	}

	svc = NewIssuerNameService(config_options.NewWicketOptions())
	svc.Init(request)
	if got := svc.GetCurrent(); got != internalOrig {
		t.Fatalf("GetCurrent() by default = %q", got)
	}
}

func TestGetWicketRelativeUrlNormalizesLeadingSlashes(t *testing.T) {
	urls := NewServerUrls(forwardedRequest(trustedPeer, nil))
	base := urls.BaseUrl()
	cases := map[string]string{
		"~/error":         base + "error",
		"~//error":        base + "error",
		"~///error":       base + "error",
		"~/":              base,
		"~//":             base,
		"/error":          "/error",
		"error":           "/error",
		"https://x/error": "https://x/error",
	}
	for value, want := range cases {
		if got := urls.GetWicketRelativeUrl(value); got != want {
			t.Errorf("GetWicketRelativeUrl(%q) = %q, want %q", value, got, want)
		}
	}
}
