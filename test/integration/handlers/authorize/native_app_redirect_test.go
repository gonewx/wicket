// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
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

// pkce are the parameters of a client that uses PKCE, for redirect.
func pkce(redirect string) url.Values {
	return url.Values{
		wicket.AuthorizeRequestRedirectUri:         {redirect},
		wicket.AuthorizeRequestCodeChallenge:       {challengeOf(sceneVerifier)},
		wicket.AuthorizeRequestCodeChallengeMethod: {wicket.CodeChallengeMethodsSha256},
	}
}

// TestLoopbackRedirectPort: the port of a loopback address is free for a
// client whose code is of no use without the verifier, and for no other one.
func TestLoopbackRedirectPort(t *testing.T) {
	t.Parallel()
	otherPorts := []string{
		"http://127.0.0.1/cb", "http://127.0.0.1:1/cb", "http://127.0.0.1:51004/cb", "http://127.0.0.1:65535/cb",
		"http://[::1]:8080/six?a=b", "http://[::1]:51004/six?a=b",
	}
	never := []string{
		"http://127.0.0.1:0/cb", "http://127.0.0.1:65536/cb", "http://127.0.0.1:+80/cb", "http://127.0.0.1:-1/cb", "http://127.0.0.1:/cb",
		"http://127.0.0.1:51004/other", "http://127.0.0.1:51004/cb?a=b", "http://127.0.0.1:51004/six?a=b", "http://[::1]:51004/cb", "http://[::1]:51004/six",
		"http://localhost:51004/cb", "http://localhost:51004/local", "http://127.0.0.2:51004/cb", "http://127.0.0.2:51004/two",
		"https://127.0.0.1:51004/cb", "https://127.0.0.1:51004/tls", "HTTP://127.0.0.1:51004/cb",
		"http://127.0.0.1:80@evil.example/cb", "http://127.0.0.1.evil.example/cb", "http://127.0.0.1.evil.example:51004/cb",
	}
	exact := []string{"http://127.0.0.1:8080/cb", "http://[::1]/six?a=b", "http://localhost/local", "http://127.0.0.2/two", "https://127.0.0.1/tls"}

	for _, requirePkce := range []bool{true, false} {
		for _, allowPlain := range []bool{false, true} {
			name := map[bool]string{true: "PKCE required", false: "PKCE not required"}[requirePkce] +
				map[bool]string{true: ", plain allowed", false: ""}[allowPlain]
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				client := func(client *storage_models.Client) {
					client.RedirectUris = exact
					client.RequirePkce, client.AllowPlainTextPkce = requirePkce, allowPlain
				}
				inBubble(t, sceneOptions{client: client}, func(t *testing.T, s *loginScene) {
					s.authenticate("alice")
					accepted, refused := exact, append(slices.Clone(never), otherPorts...)
					if requirePkce && !allowPlain {
						accepted, refused = append(slices.Clone(exact), otherPorts...), never
					}
					for _, redirect := range accepted {
						for _, form := range []requestForm{formPlain, formPushed} {
							s.form = form
							code := s.redirectedTo(s.start(pkce(redirect)), redirect).Get("code")
							status, answer := s.exchange(code, url.Values{"redirect_uri": {redirect}, "code_verifier": {sceneVerifier}})
							require.Equal(t, http.StatusOK, status, "%s: %v", redirect, answer)
						}
					}
					for _, redirect := range refused {
						s.requireRedirectUriRefused(redirect, pkce(redirect))
					}
				})
			})
		}
	}
}

// TestLoopbackCodeIsBoundToThePort: the token request has to name the address
// the code was sent to.
func TestLoopbackCodeIsBoundToThePort(t *testing.T) {
	t.Parallel()
	client := func(client *storage_models.Client) {
		client.RedirectUris = []string{"http://127.0.0.1/cb"}
		client.RequirePkce = true
	}
	inBubble(t, sceneOptions{client: client}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		const redirect = "http://127.0.0.1:51004/cb"
		for _, other := range []string{"http://127.0.0.1:51005/cb", "http://127.0.0.1/cb"} {
			code := s.redirectedTo(s.start(pkce(redirect)), redirect).Get("code")
			status, answer := s.exchange(code, url.Values{"redirect_uri": {other}, "code_verifier": {sceneVerifier}})
			require.Equal(t, http.StatusBadRequest, status)
			require.Equal(t, "invalid_grant", answer["error"])
		}
	})
}

// TestTokensNeverReachAnUnregisteredPort: PKCE does not protect tokens in the
// authorization response, so these clients are compared exactly.
func TestTokensNeverReachAnUnregisteredPort(t *testing.T) {
	t.Parallel()
	const exact = "http://127.0.0.1:8080/cb"
	others := []string{"http://127.0.0.1:51004/cb", "http://127.0.0.1/cb"}
	for _, tc := range []struct {
		responseType string
		grants       []string
	}{
		{"id_token", wicket.GrantTypesImplicit},
		{"id_token token", wicket.GrantTypesImplicit},
		{"code id_token token", wicket.GrantTypesHybrid},
	} {
		for _, mode := range []string{wicket.ResponseModesFragment, wicket.ResponseModesFormPost} {
			t.Run(tc.responseType+"/"+mode, func(t *testing.T) {
				t.Parallel()
				client := func(client *storage_models.Client) {
					require.NoError(t, client.SetAllowedGrantTypes(tc.grants))
					client.RedirectUris = []string{exact}
					client.RequirePkce = true
					client.AllowAccessTokensViaBrowser = true
				}
				inBubble(t, sceneOptions{client: client}, func(t *testing.T, s *loginScene) {
					s.authenticate("alice")
					parameters := func(redirect string) url.Values {
						values := pkce(redirect)
						values.Set(wicket.AuthorizeRequestResponseType, tc.responseType)
						values.Set(wicket.AuthorizeRequestResponseMode, mode)
						return values
					}
					for _, redirect := range others {
						s.requireRedirectUriRefused(redirect, parameters(redirect))
						refused := s.start(parameters(redirect))
						require.Empty(t, refused.body)
						require.NotContains(t, refused.location, "token")
						require.NotContains(t, refused.location, "127.0.0.1")
					}

					result := s.start(parameters(exact))
					var answer url.Values
					if mode == wicket.ResponseModesFormPost {
						answer = requireFormPost(t, result.body, exact)
					} else {
						address, fragment, _ := strings.Cut(result.location, "#")
						require.Equal(t, exact, address)
						var err error
						answer, err = url.ParseQuery(fragment)
						require.NoError(t, err)
					}
					for name := range strings.FieldsSeq(tc.responseType) {
						if name == wicket.ResponseTypesToken {
							name = "access_token"
						}
						require.NotEmpty(t, answer.Get(name), name)
					}
				})
			})
		}
	}
}

// TestLoopbackPortAfterLogout: the address after a logout is compared exactly.
func TestLoopbackPortAfterLogout(t *testing.T) {
	t.Parallel()
	const registeredAddress = "http://127.0.0.1:8080/bye"
	client := func(client *storage_models.Client) {
		client.RequirePkce = true
		client.PostLogoutRedirectUris = []string{registeredAddress}
	}
	inBubble(t, sceneOptions{client: client}, func(t *testing.T, s *loginScene) {
		s.hostPages.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
			interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
			request, err := interaction.GetLogoutContext(r.Context(), r.URL.Query().Get("logoutId"))
			if err != nil || request == nil {
				http.Error(w, "no logout context", http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, "to:"+request.PostLogoutRedirectUri)
		})
		s.authenticate("alice")
		for address, want := range map[string]string{
			registeredAddress:            "to:" + registeredAddress,
			"http://127.0.0.1:51004/bye": "to:",
			"http://127.0.0.1/bye":       "to:",
		} {
			result := s.open("/" + wicket.ProtocolRoutePathsEndSession + "?" + url.Values{
				"id_token_hint": {s.identityToken("alice")}, "post_logout_redirect_uri": {address},
			}.Encode())
			s.requirePage(result, "logout")
			require.Equal(t, want, s.open(result.location).body, address)
		}
	})
}
