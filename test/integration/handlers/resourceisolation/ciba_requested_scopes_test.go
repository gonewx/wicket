// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBackchannelRequestKeepsSelectedScopesOnly(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, tc := range map[string]struct {
		scope, resources string
		stored           string
		first, refresh   string
	}{
		"isolated resource": {
			scope: "openid a.read c.read offline_access", resources: "A",
			stored: "openid a.read offline_access",
			first:  "A | a.read offline_access", refresh: "- | offline_access openid",
		},
		"other resource": {
			scope: "openid c.read d.read offline_access", resources: "C",
			stored: "openid c.read offline_access",
			first:  "C | c.read offline_access", refresh: "C | c.read offline_access openid",
		},
		"two resources": {
			scope: "openid s.read c.read d.read a.read offline_access", resources: "C D",
			stored: "openid s.read c.read d.read offline_access",
			first:  "C D | c.read d.read offline_access openid s.read", refresh: "C D | c.read d.read offline_access openid s.read",
		},
		"no resource": {
			scope:  "openid a.read c.read offline_access",
			stored: "openid a.read c.read offline_access",
			first:  "C | c.read offline_access openid", refresh: "C | c.read offline_access openid",
		},
	} {
		t.Run(name, func(t *testing.T) {
			id := f.openCiba(t, tc.scope, tc.resources)
			require.Equal(t, strings.Fields(tc.stored), f.storedCiba(t, id).RequestedScopes)
			f.approveCiba(t, id, nil)
			tokens := f.redeemCiba(t, id, "")
			f.requireTokens(t, tc.first, tokens)
			f.requireTokens(t, tc.refresh, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), ""))
		})
	}
}
