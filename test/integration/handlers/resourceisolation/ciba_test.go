// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestBackchannelRedeemsNarrowedRequest(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	const scope = "openid a.read b.read s.read offline_access"
	narrow := func(t *testing.T, scopes string, resources []string) string {
		t.Helper()
		id := f.openCiba(t, scope, "A B")
		f.approveCiba(t, id, func(r *storage_models.BackchannelAuthenticationRequest) {
			r.RequestedScopes = strings.Fields(scopes)
			r.RequestedResourceGaps = resources
		})
		return id
	}

	t.Run("resources are left", func(t *testing.T) {
		const scopes = "openid a.read offline_access"
		requireInvalidTarget(t, f.redeemCiba(t, narrow(t, scopes, identifiers("A")), "B"))
		for _, name := range []string{"A", ""} {
			tokens := f.redeemCiba(t, narrow(t, scopes, identifiers("A")), name)
			f.requireTokens(t, "A | a.read offline_access", tokens)
			f.requireTokens(t, "A | a.read offline_access", f.refreshWith(t, cibaClient, tokens.get("refresh_token"), "A"))
			f.requireTokens(t, "- | offline_access openid", f.refreshWith(t, cibaClient, tokens.get("refresh_token"), ""))
			requireInvalidTarget(t, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), "B"))
		}
	})
	for name, resources := range map[string][]string{"nil": nil, "empty": {}} {
		for scopes, want := range map[string]string{
			"openid offline_access": "- | offline_access openid",
			"s.read offline_access": "- | offline_access s.read",
		} {
			t.Run("no resource is left/"+name+"/"+scopes, func(t *testing.T) {
				tokens := f.redeemCiba(t, narrow(t, scopes, resources), "")
				f.requireTokens(t, want, tokens)
				f.requireTokens(t, want, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), ""))
				for _, name := range []string{"A", "C"} {
					requireInvalidTarget(t, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), name))
				}
			})
		}
	}
	t.Run("a resource without scope is left", func(t *testing.T) {
		for _, name := range []string{"", "A"} {
			requireInvalidTarget(t, f.redeemCiba(t, narrow(t, "openid a.read offline_access", identifiers("A B")), name))
		}
	})
	require.Equal(t, identifiers("A B"), f.storedCiba(t, f.openCiba(t, scope, "A B")).RequestedResourceGaps)
}
