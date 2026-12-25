// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
)

// TestSignedLoginRequirements: nothing next to a request object takes away
// the login it asks for, neither at the entry nor on the way back.
func TestSignedLoginRequirements(t *testing.T) {
	prompt := func(values ...string) url.Values { return url.Values{promptParameter: values} }
	maxAge := func(values ...string) url.Values { return url.Values{maxAgeParameter: values} }
	suppressed := url.Values{wicket.SuppressedPrompt: {"login"}}

	for _, requirement := range []struct {
		name   string
		signed map[string]any
		outer  []url.Values
	}{
		{
			"login", map[string]any{promptParameter: "login"},
			[]url.Values{nil, prompt(""), prompt("none"), prompt("", "none"), prompt("none", ""), suppressed, maxAge("99999999"), maxAge("")},
		},
		{
			"login next to an unknown value", map[string]any{promptParameter: "login foo"},
			[]url.Values{nil, prompt(""), prompt("none"), prompt("", "none"), suppressed, maxAge("99999999")},
		},
		{
			"max_age=60", map[string]any{maxAgeParameter: 60},
			[]url.Values{nil, maxAge(""), maxAge("99999999"), maxAge("", "99999999"), maxAge("99999999", ""), suppressed, prompt("")},
		},
		{
			"max_age=0", map[string]any{maxAgeParameter: 0},
			[]url.Values{nil, maxAge(""), maxAge("99999999"), maxAge("", "99999999"), suppressed, prompt("")},
		},
	} {
		t.Run(requirement.name, func(t *testing.T) {
			forEachObjectForm(t, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				for _, outer := range requirement.outer {
					t.Logf("outer %v", outer)
					time.Sleep(2 * time.Minute)
					entered := s.startSigned(requirement.signed, outer)
					s.requirePage(entered, "login")
					s.requireLoginRequired(s.open(entered.returnUrl))

					entered = s.startSigned(requirement.signed, outer)
					s.requirePage(entered, "login")
					time.Sleep(10 * time.Second)
					s.authenticate("alice")
					authenticated := time.Now().Unix()
					time.Sleep(10 * time.Second)
					answered := s.open(entered.returnUrl)
					s.requireCode(answered)
					require.EqualValues(t, authenticated, s.redeem(answered.code)["auth_time"])
				}
			})
		})
	}
}

// TestSignedMaximumAgeNextToOuterNone: a prompt that only the query has still
// counts, and it cannot turn an exceeded age into a code.
func TestSignedMaximumAgeNextToOuterNone(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(2 * time.Minute)
		s.requireLoginRequired(s.startSigned(map[string]any{maxAgeParameter: 60}, loginParameters(promptParameter, "none")))
	})
}

func TestSignedMaximumAgeWithoutEffect(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(time.Hour)
		s.requireCode(s.startSigned(map[string]any{maxAgeParameter: json.RawMessage("9223372036854774784")}, loginParameters(maxAgeParameter, "0")))
		require.Zero(t, s.logins)
	})
}
