// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package discovery

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	config_options "github.com/gonewx/wicket/config/options"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const allTrustedProxyHeaders = config_options.TrustedProxyHeaderXForwardedProto |
	config_options.TrustedProxyHeaderXForwardedHost |
	config_options.TrustedProxyHeaderForwardedProto |
	config_options.TrustedProxyHeaderForwardedHost

// forwardedGet sends a GET to path on the pipeline test server, as a reverse
// proxy terminating TLS for id.example would, and returns the response
// without following redirects.
func forwardedGet(t *testing.T, pipeline *integration_common.WicketPipeline, path string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, pipeline.TestServer.URL+path, nil)
	require.NoError(t, err)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "id.example")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func forwardedDiscovery(t *testing.T, pipeline *integration_common.WicketPipeline) string {
	t.Helper()
	response := forwardedGet(t, pipeline, integration_common.DiscoveryEndpoint)
	require.Equal(t, http.StatusOK, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return string(body)
}

func trustLoopbackProxy(pipeline *integration_common.WicketPipeline, networks ...string) {
	pipeline.Options.TrustedProxy = &config_options.TrustedProxyOptions{
		Networks: networks,
		Headers:  allTrustedProxyHeaders,
	}
}

func TestTrustedProxyDiscoveryUsesForwardedOrigin(t *testing.T) {
	a := require.New(t)
	pipeline := newDiscoveryPipeline(t)
	trustLoopbackProxy(pipeline, "127.0.0.0/8", "::1/128")

	data := forwardedDiscovery(t, pipeline)

	a.Equal("https://id.example", gjson.Get(data, "issuer").String())
	for _, field := range []string{"jwks_uri", "authorization_endpoint"} {
		a.True(strings.HasPrefix(gjson.Get(data, field).String(), "https://id.example/"), "%s = %q", field, gjson.Get(data, field).String())
	}
}

func TestTrustedProxyDiscoveryOffByDefault(t *testing.T) {
	a := require.New(t)
	pipeline := newDiscoveryPipeline(t)

	data := forwardedDiscovery(t, pipeline)

	a.Equal(pipeline.TestServer.URL, gjson.Get(data, "issuer").String())
	a.True(strings.HasPrefix(gjson.Get(data, "jwks_uri").String(), pipeline.TestServer.URL+"/"))
	a.True(strings.HasPrefix(gjson.Get(data, "authorization_endpoint").String(), pipeline.TestServer.URL+"/"))
}

func TestTrustedProxyDiscoveryIgnoresUntrustedPeer(t *testing.T) {
	a := require.New(t)
	pipeline := newDiscoveryPipeline(t)
	trustLoopbackProxy(pipeline, "10.0.0.0/8")

	data := forwardedDiscovery(t, pipeline)

	a.Equal(pipeline.TestServer.URL, gjson.Get(data, "issuer").String())
	a.True(strings.HasPrefix(gjson.Get(data, "jwks_uri").String(), pipeline.TestServer.URL+"/"))
	a.True(strings.HasPrefix(gjson.Get(data, "authorization_endpoint").String(), pipeline.TestServer.URL+"/"))
}

func TestTrustedProxyErrorPageRedirectUsesForwardedOrigin(t *testing.T) {
	a := require.New(t)
	pipeline := newDiscoveryPipeline(t)
	trustLoopbackProxy(pipeline, "127.0.0.0/8", "::1/128")
	// "~/error" rather than "~//error": utils.IsLocalUrl treats "~//…" as not
	// local, and the error page redirect resolves local URLs only.
	pipeline.Options.UserInteraction.ErrorUrl = "~/error"

	query := url.Values{
		"client_id":     {"unknown"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"redirect_uri":  {"https://client.example/cb"},
	}
	response := forwardedGet(t, pipeline, integration_common.AuthorizeEndpoint+"?"+query.Encode())

	a.Contains([]int{http.StatusFound, http.StatusSeeOther}, response.StatusCode)
	location := response.Header.Get("Location")
	a.True(strings.HasPrefix(location, "https://id.example/error"), "Location = %q", location)
}
