// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/facebook"
)

// loginCookies are the correlation cookies the browser sends to the callback.
func (s *externalScene) loginCookies() []*http.Cookie {
	s.t.Helper()
	address, err := url.Parse(callbackAddress(""))
	require.NoError(s.t, err)
	var found []*http.Cookie
	for _, cookie := range s.browser.Jar.Cookies(address) {
		if strings.HasPrefix(cookie.Name, authcore.CorrelationPrefix) {
			found = append(found, cookie)
		}
	}
	return found
}

// callbackWith comes back with state and exactly the given cookies.
func (s *externalScene) callbackWith(state string, cookies []*http.Cookie) *http.Response {
	s.t.Helper()
	request, err := http.NewRequest(http.MethodGet, callbackAddress(state), nil)
	require.NoError(s.t, err)
	request.Header.Set("Cookie", cookieHeader(cookies))
	response, err := (&processTransport{handler: s.handler}).RoundTrip(request)
	require.NoError(s.t, err)
	return response
}

// inTabs opens an address in each of n tabs at the same time.
func (s *externalScene) inTabs(n int, address func(tab int) string) []*http.Response {
	responses := make([]*http.Response, n)
	var group sync.WaitGroup
	for tab := range n {
		group.Go(func() {
			response, err := s.browser.Get(address(tab))
			if assert.NoError(s.t, err) {
				responses[tab] = response
			}
		})
	}
	group.Wait()
	return responses
}

func TestParallelLoginsInTabs(t *testing.T) {
	t.Parallel()
	inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
		const tabs = 20
		started := s.inTabs(tabs, func(tab int) string { return fmt.Sprintf("%s/host/challenge?returnUrl=/%d", sceneBase, tab) })
		finished := s.inTabs(tabs, func(tab int) string { return callbackAddress(stateOf(locationOf(t, started[tab]))) })
		for tab, response := range finished {
			s.requireSuccess(response)
			require.Equal(t, fmt.Sprintf("/%d", tab), locationOf(t, response).Query().Get("returnUrl"))
		}
		require.Empty(t, s.loginCookies())
	})
}

func TestMoreLoginsThanKept(t *testing.T) {
	t.Parallel()

	const logins, kept = 30, 20
	start := func(s *externalScene) []string {
		states := make([]string, logins)
		for i := range states {
			states[i] = stateOf(s.challenge("/"))
			time.Sleep(time.Millisecond)
		}
		return states
	}
	t.Run("at the same time", func(t *testing.T) {
		t.Parallel()
		inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
			states := start(s)
			for i, response := range s.inTabs(logins, func(tab int) string { return callbackAddress(states[tab]) }) {
				if i >= logins-kept {
					s.requireSuccess(response)
				}
			}
		})
	})
	for _, newestFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("one after the other, newest first %v", newestFirst), func(t *testing.T) {
			t.Parallel()
			inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
				states := start(s)
				failed := 0
				for n := range states {
					i := n
					if newestFirst {
						i = logins - 1 - n
					}
					response := s.callback(states[i])
					if i >= logins-kept {
						s.requireSuccess(response)
					} else if !succeeded(response) {
						s.requireFailure(response)
						failed++
					}
				}
				require.Equal(t, logins-kept-1, failed, "logins given up")
			})
		})
	}
}

// earlierCookie is a correlation cookie an earlier version wrote.
func earlierCookie(n int, path string) *http.Cookie {
	random := make([]byte, 32)
	random[0] = byte(n)
	return &http.Cookie{Name: authcore.CorrelationPrefix + base64.RawURLEncoding.EncodeToString(random), Value: authcore.CorrelationMarker, Path: path}
}

func TestCorrelationRemovalIsBounded(t *testing.T) {
	t.Parallel()
	inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
		base, err := url.Parse(sceneBase)
		require.NoError(t, err)
		for n := range 45 {
			path := "/"
			if n%5 == 0 {
				path = "/signin-facebook"
			}
			s.browser.Jar.SetCookies(base, []*http.Cookie{earlierCookie(n, path)})
		}
		require.Len(t, s.loginCookies(), 45)

		// step runs one request and checks how many cookies it takes away.
		step := func(request func(), added int) {
			t.Helper()
			before := len(s.loginCookies())
			request()
			removed := before + added - len(s.loginCookies())
			require.GreaterOrEqual(t, removed, 0)
			require.LessOrEqual(t, removed, 10)
		}
		var first, second string
		step(func() { first = stateOf(s.challenge("/first")) }, 1)
		time.Sleep(time.Second)
		step(func() { second = stateOf(s.challenge("/second")) }, 1)
		step(func() { s.requireSuccess(s.callback(second)) }, -1)
		step(func() { s.requireSuccess(s.callback(first)) }, -1)
		for range 5 {
			step(func() { s.requireSuccess(s.callback(stateOf(s.challenge("/")))) }, 0)
		}
		require.LessOrEqual(t, len(s.loginCookies()), 20)
	})
}

// TestFinishedLoginCannotBeRepeated shows only that the browser cannot repeat
// a callback, not that the server accepts one once.
func TestFinishedLoginCannotBeRepeated(t *testing.T) {
	t.Parallel()
	inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
		state := stateOf(s.challenge("/"))
		s.requireSuccess(s.callback(state))
		require.Empty(t, s.loginCookies())
		s.requireFailure(s.callback(state))
		require.Equal(t, 1, s.external.count())
	})
}

func TestRemoteLoginTimeLimit(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		after time.Duration
		// kept is set when the browser still sends the cookie.
		kept, expired bool
	}{
		"within the limit":           {after: 15*time.Minute - 2*time.Second},
		"at the limit":               {after: 15 * time.Minute, kept: true},
		"a second late":              {after: 15*time.Minute + time.Second, kept: true, expired: true},
		"a second late, cookie gone": {after: 15*time.Minute + time.Second, expired: true},
		"a day later, cookie gone":   {after: 24 * time.Hour, expired: true},
		"a day later, cookie kept":   {after: 24 * time.Hour, kept: true, expired: true},
		"half a second late":         {after: 15*time.Minute + 500*time.Millisecond, kept: true, expired: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
				state := stateOf(s.challenge("/"))
				cookies := s.loginCookies()
				require.Len(t, cookies, 1)
				time.Sleep(tc.after)
				var response *http.Response
				if tc.kept {
					response = s.callbackWith(state, cookies)
				} else {
					response = s.callback(state)
				}
				if !tc.expired {
					s.requireSuccess(response)
					return
				}
				failure := s.requireFailure(response)
				require.ErrorIs(t, failure, authcore.ErrRemoteLoginExpired)
				require.Nil(t, s.failed[0], "properties of the failure")
				require.Zero(t, s.external.count())
			})
		})
	}
}

// TestRemoteLoginWithoutPracticalLimit logs in with the longest duration there
// is, with a browser that honours the lifetime of cookies.
func TestRemoteLoginWithoutPracticalLimit(t *testing.T) {
	t.Parallel()
	o := externalOptions{options: func(o *facebook.Options) { o.SetRemoteAuthenticationTimeout(math.MaxInt64) }}
	inExternalBubble(t, o, func(t *testing.T, s *externalScene) {
		state := stateOf(s.challenge("/"))
		time.Sleep(24 * time.Hour)
		s.requireSuccess(s.callback(state))
	})
}

func TestDeadlineIsNotSignedIn(t *testing.T) {
	t.Parallel()
	inExternalBubble(t, externalOptions{}, func(t *testing.T, s *externalScene) {
		s.requireSuccess(s.callback(stateOf(s.challenge("/"))))
		require.Len(t, s.received, 1)
		require.NotContains(t, s.received[0].Items, authcore.RemoteLoginDeadlineProperty)
		require.Nil(t, s.received[0].Expires())
	})
}
