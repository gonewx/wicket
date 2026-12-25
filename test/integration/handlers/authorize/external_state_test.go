// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/server"
	services_impl "github.com/gonewx/wicket/services/impl"
)

const invalidState = "The oauth state was missing or invalid."

// protection turns data protection on with a key made of fill.
func protection(fill byte) func(*di.Root) {
	return func(root *di.Root) {
		root.ServerConfig().EnableDataProtection()
		root.ServerConfig().SetDataProtectionKey(bytes.Repeat([]byte{fill}, 32))
	}
}

// stateProtector is the data protection of the state of the Facebook scheme.
func stateProtector(root *di.Root) *authcore.PropertiesDataFormat {
	return authcore.NewPropertiesDataFormat(root.DataProtectionProvider().Create("wicket.Authentication.OAuth" + wicket.FacebookAuthenticationScheme + "v1"))
}

var encodedPart = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}`)

// layers returns text and all that decoding it, and what comes out of that,
// again and again, yields.
func layers(text string) string {
	seen := map[string]bool{}
	var all strings.Builder
	var visit func(string)
	visit = func(text string) {
		if seen[text] {
			return
		}
		seen[text] = true
		all.WriteString(text + "\n")
		if decoded, err := url.QueryUnescape(text); err == nil {
			visit(decoded)
		}
		for _, part := range encodedPart.FindAllString(text, -1) {
			for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				if decoded, err := encoding.DecodeString(part); err == nil {
					visit(string(decoded))
				}
			}
		}
	}
	visit(text)
	return all.String()
}

func TestExternalLoginStateIsUnreadable(t *testing.T) {
	t.Parallel()

	const returnUrl = "/connect/authorize/callback?client_id=secret-return-address"
	for _, encrypted := range []bool{true, false} {
		t.Run(fmt.Sprintf("encrypted %v", encrypted), func(t *testing.T) {
			t.Parallel()
			o := externalOptions{options: func(o *facebook.Options) { o.SetUsePkce(true) }}
			if !encrypted {
				// Shows that layers finds what is only encoded.
				o.options = func(o *facebook.Options) {
					o.SetUsePkce(true)
					o.SetStateDataFormat(authcore.NewPropertiesDataFormat(services_impl.NewDataProtectionProvider().Create("host")))
				}
			}
			inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
				authorization := s.challenge(returnUrl)
				s.requireSuccess(s.callback(stateOf(authorization)))
				verifier := s.upstream.forms[0].Get(oauth.CodeVerifierKey)
				require.NotEmpty(t, verifier)
				visible := layers(authorization.String())
				require.Equal(t, encrypted, !strings.Contains(visible, verifier), "verifier hidden")
				require.Equal(t, encrypted, !strings.Contains(visible, "secret-return-address"), "return address hidden")
				require.Equal(t, encrypted, !strings.Contains(visible, authcore.RemoteLoginDeadlineProperty), "deadline hidden")
			})
		})
	}
}

func TestExternalLoginStateIsBound(t *testing.T) {
	t.Parallel()

	const otherCallback = "/signin-other"
	cut := func(state string) (string, string) {
		id, sealed, _ := strings.Cut(state, ".")
		return id, sealed
	}
	// Each case lets a request fail. state and cookies are those of the login
	// that has to stay usable, other those of a second login.
	type login struct {
		state  string
		cookie *http.Cookie
	}
	tests := map[string]func(s *externalScene, user, other login){
		"changed byte": func(s *externalScene, user, _ login) {
			id, _ := cut(user.state)
			for i := range user.state {
				replacement := byte('A')
				if user.state[i] == 'A' {
					replacement = 'B'
				}
				if i < 13 {
					replacement = '0' + (user.state[i]-'0'+1)%10
				}
				changed := user.state[:i] + string(replacement) + user.state[i+1:]
				failure := s.requireFailure(s.get(callbackAddress(changed)))
				if i > len(id) {
					require.EqualError(s.t, failure, invalidState, "byte %d", i)
				}
			}
		},
		"shortened": func(s *externalScene, user, _ login) {
			id, sealed := cut(user.state)
			for _, state := range []string{"", ".", id, id + ".", id + "." + sealed[:8], id + "." + sealed[:len(sealed)-1], id + "." + sealed + "." + sealed, sealed} {
				require.EqualError(s.t, s.requireFailure(s.callback(state)), invalidState)
			}
		},
		"text of another login": func(s *externalScene, user, other login) {
			id, _ := cut(user.state)
			_, sealed := cut(other.state)
			require.EqualError(s.t, s.requireFailure(s.callback(id+"."+sealed)), invalidState)
			// Not even with the key the text was made with.
			cookies := []*http.Cookie{{Name: user.cookie.Name, Value: other.cookie.Value}}
			require.EqualError(s.t, s.requireFailure(s.callbackWith(id+"."+sealed, cookies)), invalidState)
		},
		"another scheme": func(s *externalScene, user, _ login) {
			address := strings.Replace(callbackAddress(user.state), "/signin-facebook", otherCallback, 1)
			request, err := http.NewRequest(http.MethodGet, address, nil)
			require.NoError(s.t, err)
			request.AddCookie(user.cookie)
			response, err := (&processTransport{handler: s.handler}).RoundTrip(request)
			require.NoError(s.t, err)
			require.EqualError(s.t, s.requireFailure(response), invalidState)
		},
		"cookie truncated": func(s *externalScene, user, _ login) {
			cookies := []*http.Cookie{{Name: user.cookie.Name, Value: user.cookie.Value[:42]}}
			require.EqualError(s.t, s.requireFailure(s.callbackWith(user.state, cookies)), invalidState)
		},
		"cookie of another login": func(s *externalScene, user, other login) {
			cookies := []*http.Cookie{{Name: user.cookie.Name, Value: other.cookie.Value}}
			require.EqualError(s.t, s.requireFailure(s.callbackWith(user.state, cookies)), invalidState)
			require.EqualError(s.t, s.requireFailure(s.callbackWith(user.state, []*http.Cookie{other.cookie})), invalidState)
		},
		"marker of an earlier version": func(s *externalScene, user, _ login) {
			cookies := []*http.Cookie{{Name: user.cookie.Name, Value: authcore.CorrelationMarker}}
			require.EqualError(s.t, s.requireFailure(s.callbackWith(user.state, cookies)), invalidState)
		},
		"browser without the cookie": func(s *externalScene, user, _ login) {
			former := s.newBrowser()
			require.EqualError(s.t, s.requireFailure(s.callback(user.state)), invalidState)
			s.browser = former
		},
	}
	for name, fail := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inExternalBubble(t, externalOptions{otherCallback: otherCallback}, func(t *testing.T, s *externalScene) {
				begin := func() login {
					before := len(s.loginCookies())
					state := stateOf(s.challenge("/"))
					id, _ := cut(state)
					require.Len(t, s.loginCookies(), before+1)
					for _, cookie := range s.loginCookies() {
						if strings.HasSuffix(cookie.Name, id) {
							return login{state, cookie}
						}
					}
					require.Fail(t, "no cookie for the login")
					return login{}
				}
				user, other := begin(), begin()
				fail(s, user, other)
				require.Zero(t, s.external.count(), "external tickets")
				require.Len(t, s.loginCookies(), 2, "a state that cannot be read ends no login")
				s.requireSuccess(s.callback(user.state))
				s.requireSuccess(s.callback(other.state))
			})
		})
	}
}

func TestLoginKeyIsNotDisclosed(t *testing.T) {
	t.Parallel()

	var printed strings.Builder
	configure := func(o *facebook.Options) {
		events := o.Events().(*oauthcore.Events[*facebook.Options])
		redirect := events.OnRedirectToAuthorizationEndpoint
		events.OnRedirectToAuthorizationEndpoint = func(ctx *authevents.RedirectContext[*facebook.Options]) error {
			properties := ctx.Properties
			for _, value := range []any{properties, *properties, properties.Parameters(), properties.Clone()} {
				encoded, err := json.Marshal(value)
				if err != nil {
					return err
				}
				fmt.Fprintf(&printed, "%v %+v %#v %s %x %q %s\n", value, value, value, value, value, value, encoded)
			}
			for _, value := range properties.Parameters() {
				encoded, err := json.Marshal(value)
				if err != nil {
					return err
				}
				fmt.Fprintf(&printed, "%v %+v %#v %s %x %d %s\n", value, value, value, value, value, value, encoded)
			}
			return redirect(ctx)
		}
	}
	inExternalBubble(t, externalOptions{options: configure}, func(t *testing.T, s *externalScene) {
		authorization := s.challenge("/")
		state := stateOf(authorization)
		cookies := s.loginCookies()
		require.Len(t, cookies, 1)
		key, err := base64.RawURLEncoding.DecodeString(cookies[0].Value)
		require.NoError(t, err)
		id, _, _ := strings.Cut(state, ".")

		s.requireFailure(s.callback(state + "A"))
		s.requireFailure(s.callback(id))
		s.requireFailure(s.callback(""))
		s.requireFailure(s.callbackWith(state, []*http.Cookie{{Name: cookies[0].Name, Value: cookies[0].Value + "A"}}))
		s.requireSuccess(s.callback(state))
		s.requireFailure(s.callback(state))
		time.Sleep(time.Hour)
		s.requireFailure(s.callback(state))
		s.requireFailure(s.callbackWith(state, cookies))

		var errorTexts strings.Builder
		for _, failure := range s.failures {
			fmt.Fprintf(&errorTexts, "%v %+v %#v\n", failure, failure, failure)
		}
		for where, text := range map[string]string{
			"log": s.logs.everything(), "address": layers(authorization.String()), "errors": errorTexts.String(), "printed properties": printed.String(),
		} {
			require.NotEmpty(t, text, where)
			for _, form := range []string{
				cookies[0].Value, string(key), base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key),
				strings.Trim(fmt.Sprint(key), "[]"), strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", key), "[]byte{"), "}"),
			} {
				require.False(t, strings.Contains(text, form), "%s holds the key as %q", where, form)
			}
		}
		require.Contains(t, printed.String(), ".login_key")
		require.NotContains(t, s.logs.everything(), "Set-Cookie")
		require.NotEmpty(t, s.logs.find(-4, "HandleChallenge with Location"))
	})
}

func TestExternalLoginStateAcrossInstances(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		first, second func(*di.Root)
		succeeds      bool
	}{
		"no data protection":  {succeeds: true},
		"shared key":          {first: protection(1), second: protection(1), succeeds: true},
		"different keys":      {first: protection(1), second: protection(2)},
		"only one of the two": {second: protection(1)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				first := newExternalScene(t, externalOptions{scene: sceneOptions{configure: tc.first}})
				second := newExternalScene(t, externalOptions{scene: sceneOptions{configure: tc.second}})
				state := stateOf(first.challenge("/"))
				response := second.callbackWith(state, first.loginCookies())
				if tc.succeeds {
					second.requireSuccess(response)
					return
				}
				require.EqualError(t, second.requireFailure(response), invalidState)
			})
		})
	}
}

func TestStateOfEarlierVersionIsRefused(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*di.Root){"no data protection": nil, "data protection": protection(1)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inExternalBubble(t, externalOptions{scene: sceneOptions{configure: configure}}, func(t *testing.T, s *externalScene) {
				cookie := earlierCookie(1, "/")
				id := strings.TrimPrefix(cookie.Name, authcore.CorrelationPrefix)
				target := "/host/external"
				properties := auth.NewProperties()
				properties.SetRedirectUri(&target)
				properties.Items[authcore.CorrelationProperty] = id
				state, err := stateProtector(s.root).Protect(properties)
				require.NoError(t, err)
				require.NotNil(t, stateProtector(s.root).Unprotect(state))

				response := s.callbackWith(state, []*http.Cookie{cookie})
				require.EqualError(t, s.requireFailure(response), invalidState)
				require.Zero(t, s.external.count())
				s.requireSuccess(s.callback(stateOf(s.challenge("/"))))
			})
		})
	}
}

func TestHostStateFormatIsUsedAsIs(t *testing.T) {
	t.Parallel()

	format := authcore.NewPropertiesDataFormat(services_impl.NewDataProtectionProvider().Create("host"))
	o := externalOptions{options: func(o *facebook.Options) { o.SetStateDataFormat(format) }}
	inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
		state := stateOf(s.challenge("/"))
		read := format.Unprotect(state)
		require.NotNil(t, read)
		require.Equal(t, "/host/external?returnUrl=%2F", *read.RedirectUri())
		s.requireSuccess(s.callback(state))

		state = stateOf(s.challenge("/"))
		cookies := s.loginCookies()
		time.Sleep(15*time.Minute + time.Second)
		require.ErrorIs(t, s.requireFailure(s.callbackWith(state, cookies)), authcore.ErrRemoteLoginExpired)
	})
}

func TestExternalLoginMapsToLocalUser(t *testing.T) {
	t.Parallel()

	t.Run("scheme of its own", func(t *testing.T) {
		t.Parallel()
		inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
			entered := s.startAtLogin(nil)
			returned := s.callback(stateOf(s.challenge(entered.returnUrl)))
			s.requireSuccess(returned)
			require.Zero(t, s.tickets.count(), "sessions before the user is mapped")
			mapped := locationOf(t, s.get(locationOf(t, returned).String()))
			require.Equal(t, 1, s.tickets.count())
			session := s.tickets.tickets["ticket-1"]
			require.Equal(t, "alice", session.FindFirst(wicket.JwtClaimTypesSubject).Value)
			require.EqualValues(t, time.Now().Unix(), session.FindFirst(wicket.JwtClaimTypesAuthenticationTime).Value)
			require.Equal(t, wicket.FacebookAuthenticationScheme, session.FindFirst(wicket.JwtClaimTypesIdentityProvider).Value)
			answered := s.open(mapped.String())
			s.requireCode(answered)
			require.Equal(t, "alice", s.redeem(answered.code)["sub"])
		})
	})

	t.Run("no scheme of its own", func(t *testing.T) {
		t.Parallel()
		o := externalOptions{options: func(o *facebook.Options) { o.SetSignInScheme("") }}
		inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
			response := s.callback(stateOf(s.challenge("/")))
			require.Equal(t, "/external-failure", locationOf(t, response).Path)
			failed := s.logs.find(4, "request-handler processing failed")
			require.Len(t, failed, 1)
			require.Contains(t, failed[0].attrs["error"], server.ErrSignInWithoutSubject.Error())
			require.Zero(t, s.tickets.count())
		})
	})
}

// TestExternalLoginAnswersPromptLogin takes a request with prompt=login of a
// client from the authorization endpoint over the provider back to the
// authorization endpoint, and on to the code.
func TestExternalLoginAnswersPromptLogin(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*di.Root){"no data protection": nil, "data protection": protection(1)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := externalOptions{
				scene:   sceneOptions{configure: configure},
				options: func(o *facebook.Options) { o.SetUsePkce(true) },
			}
			inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
				// The user is logged in already, so only a new login helps.
				s.authenticate("alice")
				time.Sleep(time.Hour)
				entered := s.startAtLogin(loginParameters(promptParameter, "login"))
				receipt := s.receiptOf(entered.returnUrl)
				require.NotEmpty(t, receipt)

				authorization := s.challenge(entered.returnUrl)
				time.Sleep(5 * time.Minute)
				returned := s.callback(stateOf(authorization))
				s.requireSuccess(returned)
				authenticated := time.Now().Unix()
				back := locationOf(t, s.get(locationOf(t, returned).String()))
				require.Equal(t, entered.returnUrl, back.RequestURI(), "the return address")
				require.Equal(t, receipt, s.receiptOf(back.RequestURI()))

				answered := s.open(back.String())
				s.requireCode(answered)
				token := s.redeem(answered.code)
				require.Equal(t, "alice", token["sub"])
				require.EqualValues(t, authenticated, token["auth_time"])
				require.Equal(t, 1, s.logins, "visits to the login page")
			})
		})
	}

	t.Run("without the external login", func(t *testing.T) {
		t.Parallel()
		inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
			s.authenticate("alice")
			time.Sleep(time.Hour)
			entered := s.startAtLogin(loginParameters(promptParameter, "login"))
			s.requireLoginRequired(s.open(entered.returnUrl))
		})
	})
}
