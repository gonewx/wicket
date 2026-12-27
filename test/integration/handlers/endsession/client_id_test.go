// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package endsession

import (
	"bytes"
	"log/slog"
	"net/http"
	urlpkg "net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const signoutCallback = "https://client1/signout-callback"

// TestClientIdNextToAnIdTokenHint sends a logout request with bob's identity
// token for client1 and a client_id.
func TestClientIdNextToAnIdTokenHint(t *testing.T) {
	for name, test := range map[string]struct {
		clientIds []string
		accepted  bool
	}{
		"none":            {nil, true},
		"empty":           {[]string{""}, true},
		"the same":        {[]string{"client1"}, true},
		"the same twice":  {[]string{"client1", "client1"}, true},
		"another":         {[]string{"client2"}, false},
		"unknown":         {[]string{"private-7f3a"}, false},
		"other case":      {[]string{"Client1"}, false},
		"another second":  {[]string{"client1", "client2"}, false},
		"another first":   {[]string{"client2", "client1"}, false},
		"empty, another":  {[]string{"", "client2"}, false},
		"empty, the same": {[]string{"", "client1"}, true},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+"/"+method, func(t *testing.T) {
				a := require.New(t)
				pipeline := newEndSessionPipeline()
				t.Cleanup(pipeline.TestServer.Close)
				a.NoError(pipeline.Login("bob"))
				values := urlpkg.Values{"id_token_hint": {issueIdentityToken(t, pipeline, "client1")},
					"post_logout_redirect_uri": {signoutCallback}, "state": {"foo"}}
				if test.clientIds != nil {
					values["client_id"] = test.clientIds
				}
				target, body := endSessionUrl(t, pipeline, values.Encode()), ""
				if method == http.MethodPost {
					target, body = pipeline.TestServer.URL+integration_common.EndSessionEndpoint, values.Encode()
				}
				request, err := http.NewRequest(method, target, strings.NewReader(body))
				a.NoError(err)
				if method == http.MethodPost {
					request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				response, err := pipeline.BrowserClient.Do(request)
				a.NoError(err)
				a.NoError(response.Body.Close())

				a.True(pipeline.LogoutWasCalled, "the user does not reach the logout page")
				a.NotNil(pipeline.LogoutRequest)
				a.Equal(!test.accepted, pipeline.LogoutRequest.ShowSignoutPrompt())
				if test.accepted {
					a.Equal("client1", pipeline.LogoutRequest.ClientId)
					a.Equal(signoutCallback+"?state=foo", pipeline.LogoutRequest.PostLogoutRedirectUri)
				} else {
					a.Empty(pipeline.LogoutRequest.ClientId)
					a.Empty(pipeline.LogoutRequest.ClientName)
					a.Empty(pipeline.LogoutRequest.PostLogoutRedirectUri)
				}
			})
		}
	}
}

func TestClientIdWithoutAnIdTokenHint(t *testing.T) {
	a := require.New(t)
	pipeline := newEndSessionPipeline()
	a.NoError(pipeline.Login("bob"))
	_, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline, "client_id=client1&post_logout_redirect_uri="+signoutCallback))
	a.NoError(err)
	a.NotNil(pipeline.LogoutRequest)
	a.True(pipeline.LogoutRequest.ShowSignoutPrompt())
	a.Empty(pipeline.LogoutRequest.PostLogoutRedirectUri)
}

func TestLogOfAMismatchedClientId(t *testing.T) {
	a := require.New(t)
	var logs bytes.Buffer
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	configureEndSessionPipeline(pipeline)
	a.NoError(pipeline.Login("bob"))
	hint := issueIdentityToken(t, pipeline, "client1")
	_, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline, "client_id=private-7f3a&id_token_hint="+hint))
	a.NoError(err)
	pipeline.TestServer.Close()
	a.Contains(logs.String(), "client_id is not the client the id_token_hint was issued to")
	a.Contains(logs.String(), "clientId=client1")
	a.NotContains(logs.String(), "private-7f3a")
	a.NotContains(logs.String(), hint)
}
