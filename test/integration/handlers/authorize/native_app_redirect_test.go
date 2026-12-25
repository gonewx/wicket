// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const invalidRedirectUri = "Invalid redirect_uri"

// registered gives the client of the scene the redirect URIs uris only.
func registered(uris ...string) func(*storage_models.Client) {
	return func(client *storage_models.Client) { client.RedirectUris = uris }
}

// refusePrefixes replaces the refused prefixes of the server.
func refusePrefixes(prefixes ...string) func(*di.Root) {
	return func(root *di.Root) {
		godi.GetRequired[*config_options.WicketOptions](root).Validation.InvalidRedirectUriPrefixes = prefixes
	}
}

// redirectedTo is the query of the response the client got at redirect.
func (s *loginScene) redirectedTo(result step, redirect string) url.Values {
	s.t.Helper()
	base, _, _ := strings.Cut(redirect, "?")
	require.True(s.t, strings.HasPrefix(result.location, base+"?"), "%+v", result)
	location, err := url.Parse(result.location)
	require.NoError(s.t, err)
	return location.Query()
}

// requireRedirectUriRefused asserts that redirect is refused, both at the
// authorization endpoint and when it is pushed, and that nothing leads to it.
func (s *loginScene) requireRedirectUriRefused(redirect string, extra url.Values) {
	s.t.Helper()
	a := require.New(s.t)
	values := sceneParameters(extra)
	values.Set(wicket.AuthorizeRequestRedirectUri, redirect)
	result := s.open("/" + wicket.ProtocolRoutePathsAuthorize + "?" + values.Encode())
	a.Equal("error", result.page, "%q: %+v", redirect, result)
	s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)
	a.Equal(invalidRedirectUri, result.description, redirect)
	a.Empty(result.clientAddress, redirect)

	status, answer := s.push(values)
	a.Equal(http.StatusBadRequest, status, redirect)
	a.Equal(wicket.AuthorizeErrorsInvalidRequest.Error(), answer["error"], redirect)
	a.Equal(invalidRedirectUri, answer["error_description"], redirect)
}

func TestPrivateUseSchemeRedirect(t *testing.T) {
	t.Parallel()
	for _, redirect := range []string{
		"com.example.app:/oauth2redirect",
		"com.example.app:/oauth2redirect?a=b",
		"com.example.app:callback",
		"com.example.app://host/callback",
		"urn:ietf:wg:oauth:2.0:oob",
	} {
		for _, form := range []requestForm{formPlain, formPushed} {
			t.Run(redirect+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				options := sceneOptions{form: form, client: registered(redirect, sceneRedirect), configure: func(root *di.Root) {
					sessions := godi.GetRequired[*config_options.WicketOptions](root).ServerSideSessions
					sessions.Enabled, sessions.CookieSecure = true, false
				}}
				inBubble(t, options, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					at := func(redirect string, more ...string) url.Values {
						values := loginParameters(wicket.AuthorizeRequestRedirectUri, redirect)
						for i := 0; i < len(more); i += 2 {
							values.Set(more[i], more[i+1])
						}
						return values
					}
					answer := s.redirectedTo(s.start(at(redirect, promptParameter, "none")), redirect)
					a.Equal(wicket.AuthorizeErrorsLoginRequired.Error(), answer.Get("error"))
					a.Equal("state", answer.Get("state"))
					a.False(answer.Has("session_state"))

					s.authenticate("alice")
					a.True(s.redirectedTo(s.start(at(sceneRedirect)), sceneRedirect).Has("session_state"))
					answer = s.redirectedTo(s.start(at(redirect)), redirect)
					a.NotEmpty(answer.Get("code"))
					if strings.Contains(redirect, "?") {
						a.Equal("b", answer.Get("a"))
					}
					if redirect != "com.example.app://host/callback" {
						a.False(answer.Has("session_state"))
					}
					status, tokens := s.exchange(answer.Get("code"), url.Values{"redirect_uri": {redirect}})
					a.Equal(http.StatusOK, status, "%v", tokens)

					// The page keeps the address; whether an app gets the form
					// is up to the browser.
					page := s.start(at(redirect, wicket.AuthorizeRequestResponseMode, wicket.ResponseModesFormPost)).body
					a.NotEmpty(requireFormPost(t, page, redirect).Get("code"))
				})
			})
		}
	}
}

// TestRefusedRedirectUris: registering an address does not make it one the
// server sends a browser to.
func TestRefusedRedirectUris(t *testing.T) {
	t.Parallel()
	dangerous := []string{
		"javascript:alert(1)",
		"javascript://x/%0aalert(1)",
		"JavaScript:alert(1)",
		"java\tscript:alert(1)",
		"data:text/html,x",
		"file:///etc/hosts",
		"ftp://files.example/cb",
		"ws://web.example/cb",
	}
	always := []string{
		"vbscript:msgbox(1)",
		"VBScript:msgbox(1)",
		"https://web.example/cb#x",
		"https://web.example/cb#",
		"com.example.app:/cb#x",
		"https:/web.example/cb",
		"https:web.example",
		"http:///cb",
		"/cb",
		"//web.example/cb",
		"web.example/cb",
	}
	for name, tc := range map[string]struct {
		configure         func(*di.Root)
		refused, accepted []string
	}{
		"default prefixes":    {nil, append(dangerous, always...), []string{"com.example.app:/cb", "http://127.0.0.1/cb"}},
		"empty list":          {refusePrefixes(), append(dangerous, always...), []string{"com.example.app:/cb"}},
		"empty prefixes only": {refusePrefixes(""), append(dangerous, always...), []string{"com.example.app:/cb"}},
		"a list of the host":  {refusePrefixes("com.example."), append([]string{"com.example.app:/cb", "COM.example.app:/cb"}, always...), []string{"org.example.app:/cb"}},
		"without http":        {refusePrefixes("http:"), append([]string{"http://127.0.0.1/cb", "http://web.example/cb"}, always...), []string{sceneRedirect}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := registered(append(tc.refused, tc.accepted...)...)
			inBubble(t, sceneOptions{client: client, configure: tc.configure}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				for _, redirect := range tc.refused {
					s.requireRedirectUriRefused(redirect, nil)
				}
				for _, redirect := range tc.accepted {
					result := s.start(loginParameters(wicket.AuthorizeRequestRedirectUri, redirect))
					require.NotEmpty(t, s.redirectedTo(result, redirect).Get("code"))
				}
				for _, unknown := range []string{"org.example.other:/cb", "https://web.example/callback/", "https://web.example/Callback"} {
					s.requireRedirectUriRefused(unknown, nil)
				}
			})
		})
	}
}

// TestRefusedPrefixIsLogged: the log names the option to look at.
func TestRefusedPrefixIsLogged(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{client: registered("data:x", "/cb")}, func(t *testing.T, s *loginScene) {
		s.requireRedirectUriRefused("/cb", nil)
		require.Empty(t, s.logs.find(slog.LevelDebug, "InvalidRedirectUriPrefixes"))
		s.requireRedirectUriRefused("data:x", nil)
		require.NotEmpty(t, s.logs.find(slog.LevelDebug, "InvalidRedirectUriPrefixes"))
	})
}
