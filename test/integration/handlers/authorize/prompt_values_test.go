// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
)

const createNotOffered = "prompt value create is not supported"

// TestPromptValues: values the server does not know are left out one by one,
// and none stands alone.
func TestPromptValues(t *testing.T) {
	t.Parallel()
	const (
		client = "client"
		login  = "login"
	)
	for _, tc := range []struct {
		prompt string
		// loggedIn and anonymous are the pages the browser is sent to.
		loggedIn, anonymous string
		// refused is the description of the refusal, notOffered the one of a
		// server without an account creation page.
		refused, notOffered string
	}{
		{prompt: "login", loggedIn: login, anonymous: login},
		{prompt: " login", loggedIn: login, anonymous: login},
		{prompt: "login ", loggedIn: login, anonymous: login},
		{prompt: "consent  login", loggedIn: login, anonymous: login},
		{prompt: "login foo", loggedIn: login, anonymous: login},
		{prompt: "foo login", loggedIn: login, anonymous: login},
		{prompt: "select_account foo", loggedIn: login, anonymous: login},
		{prompt: "consent foo", loggedIn: "consent", anonymous: login},
		{prompt: "foo", loggedIn: client, anonymous: login},
		{prompt: "foo bar", loggedIn: client, anonymous: login},
		{prompt: "Login", loggedIn: client, anonymous: login},
		{prompt: "Login consent", loggedIn: "consent", anonymous: login},
		{prompt: "none", loggedIn: client, anonymous: client},
		{prompt: " none ", loggedIn: client, anonymous: client},
		{prompt: "None", loggedIn: client, anonymous: login},
		{prompt: "none login", refused: "Invalid prompt"},
		{prompt: "none none", refused: "Invalid prompt"},
		{prompt: "none foo", refused: "Invalid prompt"},
		{prompt: "foo none", refused: "Invalid prompt"},
		{prompt: "none Login", refused: "Invalid prompt"},
		{prompt: "none create", refused: "Invalid prompt", notOffered: createNotOffered},
		{prompt: "create", loggedIn: "register", anonymous: "register", notOffered: createNotOffered},
		{prompt: "create foo", loggedIn: "register", anonymous: "register", notOffered: createNotOffered},
		{prompt: "foo  create", loggedIn: "register", anonymous: "register", notOffered: createNotOffered},
		{prompt: "Create", loggedIn: client, anonymous: login},
	} {
		for _, offered := range []bool{true, false} {
			name := tc.prompt + ", account creation offered"
			if !offered {
				name = tc.prompt + ", account creation not offered"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{noAccountCreation: !offered}, func(t *testing.T, s *loginScene) {
					refused := tc.refused
					if !offered && tc.notOffered != "" {
						refused = tc.notOffered
					}
					for _, page := range []string{tc.anonymous, tc.loggedIn} {
						result := s.start(loginParameters(promptParameter, tc.prompt))
						if refused != "" {
							s.requirePage(result, "error")
							s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)
							require.Equal(t, refused, result.description)
						} else {
							s.requirePage(result, page)
						}
						s.authenticate("alice")
					}
				})
			})
		}
	}
}

// TestLoginNextToAnUnknownPrompt: the login takes place once.
func TestLoginNextToAnUnknownPrompt(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				time.Sleep(2 * time.Minute)
				for _, prompt := range []string{"login foo", "foo  login"} {
					s.logins = 0
					entered := s.startAtLogin(loginParameters(promptParameter, prompt))
					time.Sleep(time.Second)
					s.authenticate("alice")
					authenticated := time.Now().Unix()
					answered := s.open(entered.returnUrl)
					s.requireCode(answered)
					require.EqualValues(t, authenticated, s.redeem(answered.code)["auth_time"])
					require.Equal(t, 1, s.logins)

					entered = s.startAtLogin(loginParameters(promptParameter, prompt))
					s.requireLoginRequired(s.open(entered.returnUrl))
				}
			})
		})
	}
}

func TestPushedPromptIsRefusedWhenPushed(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{noAccountCreation: true}, func(t *testing.T, s *loginScene) {
		for prompt, description := range map[string]string{
			"none foo":   "Invalid prompt",
			"create foo": createNotOffered,
		} {
			for _, values := range []url.Values{
				sceneParameters(loginParameters(promptParameter, prompt)),
				{
					wicket.AuthorizeRequestClientId: {sceneClient},
					wicket.AuthorizeRequestRequest:  {s.requestObject(sceneParameters(loginParameters(promptParameter, prompt)))},
				},
			} {
				status, answer := s.push(values)
				require.Equal(t, http.StatusBadRequest, status, prompt)
				require.Equal(t, wicket.AuthorizeErrorsInvalidRequest.Error(), answer["error"], prompt)
				require.Equal(t, description, answer["error_description"], prompt)
			}
		}
	})
}
