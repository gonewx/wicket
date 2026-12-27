// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestRestrictedIdentityProviderIsRemovedWhereverItStands(t *testing.T) {
	for acr, want := range map[string]string{
		"idp:bad":                    "",
		"level1 idp:bad":             "level1",
		"tenant:t idp:bad level1":    "tenant:t level1",
		"idp:bad level1 idp:another": "level1",
		"level1 idp:google":          "level1 idp:google",
	} {
		inBubble(t, sceneOptions{client: func(c *storage_models.Client) {
			c.IdentityProviderRestrictions = []string{"google", wicket.LocalIdentityProvider}
		}}, func(t *testing.T, s *loginScene) {
			result := s.startAtLogin(url.Values{"acr_values": {acr}})
			require.Equal(t, want, s.returned(result.returnUrl).Get("acr_values"), acr)
			if want != "" && want != "level1 idp:google" {
				s.authenticate("alice")
				require.NotEqual(t, "login", s.open(result.returnUrl).page, "login loop for %q", acr)
			}
		})
	}
}
