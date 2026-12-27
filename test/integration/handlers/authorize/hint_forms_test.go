// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"crypto"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/di"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// hintKey is the key the scene signs its identity tokens with.
func (s *loginScene) hintKey() integration_common.TokenKey {
	s.t.Helper()
	credential, err := s.keys.GetSigningCredentials(s.t.Context())
	require.NoError(s.t, err)
	return integration_common.TokenKey{Private: credential.Key.(crypto.Signer), Algorithm: credential.Algorithm}
}

func TestFormsOfAnIdentityTokenHint(t *testing.T) {
	t.Parallel()
	for _, host := range integration_common.HostTokenValidatorCases() {
		t.Run(host.Name, func(t *testing.T) {
			t.Parallel()
			configure := func(root *di.Root) {
				if host.Validator != nil {
					root.ServerConfig().SetCustomTokenValidator(host.Validator)
				}
			}
			inBubble(t, sceneOptions{configure: configure}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				for _, form := range integration_common.TokenForms() {
					accepted := form.Verdict == integration_common.TokenAccepted
					s.logs.reset()
					answered := s.start(hinted(form.Of(s.hintKey(), s.identityToken("alice")), "none"))
					switch {
					case accepted && host.Fails:
						require.Equal(t, http.StatusInternalServerError, answered.status, form.Name)
					case accepted:
						s.requireCode(answered)
					default:
						if answered.err != "login_required" {
							t.Errorf("%s: %+v", form.Name, answered)
						}
						require.Empty(t, s.logs.find(slog.LevelError, ""), form.Name)
						if reason := form.Verdict.Reason(); reason != "" {
							if logged := s.logs.find(slog.LevelInfo, "JWT token validation error"); len(logged) != 1 {
								t.Errorf("%s: %v", form.Name, logged)
							} else {
								require.Contains(t, logged[0].attrs["error"], reason, form.Name)
							}
						}
					}
					host.RequireCalls(t, form.Name, accepted)
				}
			})
		})
	}
}

func TestWhiteSpaceAroundAnIdentityTokenHint(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		for _, form := range integration_common.TokenForms() {
			if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
				continue
			}
			for _, space := range integration_common.WhiteSpaces() {
				want := form.Verdict == integration_common.TokenAccepted && (space.Break || !space.Before)
				if answered := s.start(hinted(space.In(form.Of(s.hintKey(), s.identityToken("alice"))), "none")); (answered.code != "") != want {
					t.Errorf("%s, %s: %+v", form.Name, space.Name, answered)
				}
			}
		}
	})
}
