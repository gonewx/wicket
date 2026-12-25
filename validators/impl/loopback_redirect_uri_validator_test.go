// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func loopbackClient(t *testing.T, grants []string, uris ...string) *storage_models.Client {
	t.Helper()
	client := storage_models.NewClient()
	require.NoError(t, client.SetAllowedGrantTypes(grants))
	client.RedirectUris = uris
	return client
}

func TestLoopbackRedirectUri(t *testing.T) {
	t.Parallel()
	validator := NewLoopbackRedirectUriValidator(NewStrictRedirectUriValidator())
	for _, tc := range []struct {
		registered string
		accepted   []string
		refused    []string
	}{
		{
			registered: "http://127.0.0.1/cb",
			accepted:   []string{"http://127.0.0.1/cb", "http://127.0.0.1:1/cb", "http://127.0.0.1:80/cb", "http://127.0.0.1:51004/cb", "http://127.0.0.1:65535/cb"},
			refused: []string{
				"http://127.0.0.1:0/cb", "http://127.0.0.1:65536/cb", "http://127.0.0.1:99999999999999999999/cb",
				"http://127.0.0.1:+80/cb", "http://127.0.0.1:-1/cb", "http://127.0.0.1:/cb", "http://127.0.0.1: 80/cb",
				"http://127.0.0.1:8_0/cb", "http://127.0.0.1:0x50/cb", "http://127.0.0.1:80a/cb", "http://127.0.0.1:80:80/cb",
				"http://127.0.0.1:80", "http://127.0.0.1:80/", "http://127.0.0.1:80/CB", "http://127.0.0.1:80/cb/",
				"http://127.0.0.1:80/cb?a=b", "http://127.0.0.1:80/cb#x", "http://127.0.0.1:80/%63b", "http://127.0.0.1:80/x/../cb",
				"http://[::1]:80/cb", "http://localhost:80/cb", "http://127.0.0.2:80/cb", "http://127.1:80/cb",
				"https://127.0.0.1:80/cb", "HTTP://127.0.0.1:80/cb", " http://127.0.0.1:80/cb",
				"http://127.0.0.1:80@evil.example/cb", "http://user@127.0.0.1:80/cb", "http://127.0.0.1.evil.example/cb",
				"http://127.0.0.1.evil.example:80/cb", "http://127.0.0.1evil.example/cb", "http://127.0.0.1\\@evil.example/cb", "",
			},
		},
		{
			registered: "http://127.0.0.1:8080/cb",
			accepted:   []string{"http://127.0.0.1:8080/cb", "http://127.0.0.1/cb", "http://127.0.0.1:9090/cb"},
			refused:    []string{"http://127.0.0.1:9090/other", "http://[::1]:8080/cb"},
		},
		{
			registered: "http://[::1]/cb?a=b",
			accepted:   []string{"http://[::1]/cb?a=b", "http://[::1]:51004/cb?a=b"},
			refused:    []string{"http://[::1]:51004/cb", "http://[::1]:51004/cb?a=c", "http://[::1]:0/cb?a=b", "http://127.0.0.1:51004/cb?a=b", "http://[0:0:0:0:0:0:0:1]:80/cb?a=b", "http://[::2]:80/cb?a=b"},
		},
		{
			registered: "http://127.0.0.1",
			accepted:   []string{"http://127.0.0.1", "http://127.0.0.1:80"},
			refused:    []string{"http://127.0.0.1/", "http://127.0.0.1:80/", "http://127.0.0.1:80?a=b"},
		},
		{
			registered: "http://127.0.0.1?a=b",
			accepted:   []string{"http://127.0.0.1:80?a=b"},
			refused:    []string{"http://127.0.0.1:80/?a=b"},
		},
		// An unusable port is still compared exactly.
		{registered: "http://127.0.0.1:0/cb", accepted: []string{"http://127.0.0.1:0/cb"}, refused: []string{"http://127.0.0.1:80/cb", "http://127.0.0.1/cb"}},
		{registered: "http://127.0.0.1:/cb", accepted: []string{"http://127.0.0.1:/cb"}, refused: []string{"http://127.0.0.1:80/cb"}},
		// Not a loopback address by its literal form.
		{registered: "http://localhost/cb", accepted: []string{"http://localhost/cb"}, refused: []string{"http://localhost:80/cb"}},
		{registered: "http://127.0.0.2/cb", accepted: []string{"http://127.0.0.2/cb"}, refused: []string{"http://127.0.0.2:80/cb"}},
		{registered: "https://127.0.0.1/cb", accepted: []string{"https://127.0.0.1/cb"}, refused: []string{"https://127.0.0.1:80/cb"}},
		{registered: "HTTP://127.0.0.1/cb", accepted: []string{"HTTP://127.0.0.1/cb"}, refused: []string{"HTTP://127.0.0.1:80/cb", "http://127.0.0.1:80/cb"}},
		{registered: "http://127.0.0.1.evil.example/cb", refused: []string{"http://127.0.0.1.evil.example:80/cb"}},
		{registered: "http://web.example/cb", refused: []string{"http://web.example:80/cb", "http://127.0.0.1/cb"}},
	} {
		client := loopbackClient(t, wicket.GrantTypesCode, "https://web.example/cb", tc.registered)
		for _, uri := range tc.accepted {
			require.True(t, validator.IsRedirectUriValid(uri, client), "%q for %q", uri, tc.registered)
		}
		for _, uri := range tc.refused {
			require.False(t, validator.IsRedirectUriValid(uri, client), "%q for %q", uri, tc.registered)
		}
	}
}

// TestLoopbackPortNeedsAnUnusableResponse: any program of the machine can own
// the port, so the response must be of no use to it.
func TestLoopbackPortNeedsAnUnusableResponse(t *testing.T) {
	t.Parallel()
	validator := NewLoopbackRedirectUriValidator(NewStrictRedirectUriValidator())
	const exact, otherPort = "http://127.0.0.1:8080/cb", "http://127.0.0.1:9090/cb"
	for name, tc := range map[string]struct {
		grants []string
		change func(*storage_models.Client)
		want   bool
	}{
		"code with PKCE":                  {wicket.GrantTypesCode, nil, true},
		"code and client credentials":     {wicket.GrantTypesCodeAndClientCredentials, nil, true},
		"PKCE not required":               {wicket.GrantTypesCode, func(c *storage_models.Client) { c.RequirePkce = false }, false},
		"plain allowed":                   {wicket.GrantTypesCode, func(c *storage_models.Client) { c.AllowPlainTextPkce = true }, false},
		"neither":                         {wicket.GrantTypesCode, func(c *storage_models.Client) { c.RequirePkce, c.AllowPlainTextPkce = false, true }, false},
		"implicit":                        {wicket.GrantTypesImplicit, nil, false},
		"implicit and client credentials": {wicket.GrantTypesImplicitAndClientCredentials, nil, false},
		"hybrid":                          {wicket.GrantTypesHybrid, nil, false},
	} {
		client := loopbackClient(t, tc.grants, exact)
		if tc.change != nil {
			tc.change(client)
		}
		require.True(t, validator.IsRedirectUriValid(exact, client), name)
		require.Equal(t, tc.want, validator.IsRedirectUriValid(otherPort, client), name)
	}
}

func TestLoopbackPostLogoutRedirectUriIsComparedExactly(t *testing.T) {
	t.Parallel()
	validator := NewLoopbackRedirectUriValidator(NewStrictRedirectUriValidator())
	client := loopbackClient(t, wicket.GrantTypesCode, "http://127.0.0.1/cb")
	client.PostLogoutRedirectUris = []string{"http://127.0.0.1/bye"}
	require.True(t, validator.IsPostLogoutRedirectUriValid("http://127.0.0.1/bye", client))
	require.False(t, validator.IsPostLogoutRedirectUriValid("http://127.0.0.1:80/bye", client))
	require.False(t, validator.IsPostLogoutRedirectUriValid("http://127.0.0.1/cb", client))
}
