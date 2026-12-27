// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestFormsOfABackchannelHint(t *testing.T) {
	for _, host := range integration_common.HostTokenValidatorCases() {
		t.Run(host.Name, func(t *testing.T) {
			var log *integration_common.LogText
			f := newHintFixture(t, hintSetup{configure: func(p *integration_common.WicketPipeline) { log = host.Configure(p) }})
			issued, key := f.idToken("client1"), f.ServerTokenKey(t)
			for _, form := range integration_common.TokenForms() {
				hint, accepted := form.Of(key, issued), form.Verdict == integration_common.TokenAccepted
				log.Take()
				answer := f.start(url.Values{hintIdToken: {hint}})
				switch {
				case accepted && host.Fails:
					require.Equal(t, http.StatusInternalServerError, answer.status, form.Name)
				case accepted:
					require.Equal(t, http.StatusOK, answer.status, "%s: %s", form.Name, answer.body)
				default:
					if answer.status != http.StatusBadRequest || answer.get("error") != unknownUser {
						t.Errorf("%s: %d %s", form.Name, answer.status, answer.body)
					}
					text := log.Take()
					form.Verdict.RequireLogged(t, text, "JWT token validation error", hint)
					require.Equal(t, 1, strings.Count(text, "Backchannel authentication hint refused"), "%s: %s", form.Name, text)
				}
				host.RequireCalls(t, form.Name, accepted)
			}
		})
	}
}

func TestWhiteSpaceAroundABackchannelHint(t *testing.T) {
	f := newHintFixture(t, hintSetup{})
	issued, key := f.idToken("client1"), f.ServerTokenKey(t)
	for _, form := range integration_common.TokenForms() {
		if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
			continue
		}
		for _, space := range integration_common.WhiteSpaces() {
			want := http.StatusBadRequest
			if form.Verdict == integration_common.TokenAccepted && (space.Break || !space.Before) {
				want = http.StatusOK
			}
			if answer := f.start(url.Values{hintIdToken: {space.In(form.Of(key, issued))}}); answer.status != want {
				t.Errorf("%s, %s: %d, want %d", form.Name, space.Name, answer.status, want)
			}
		}
	}
}
