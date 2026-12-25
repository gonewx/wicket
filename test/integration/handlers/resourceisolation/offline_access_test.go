// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	onlineScope  = "openid sh"
	offlineScope = "openid sh offline_access"
)

// With offline_access, a token request that names no resource also reaches the
// resources that are not isolated and share a granted scope.
func TestOfflineAccessIncludesNonIsolatedResources(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	const all = "R1 R2 R3 | offline_access openid sh"
	for name, tc := range map[string]struct {
		scope, resources string
		// resource is named when the code is redeemed.
		resource string
		first    string
		refresh  string
	}{
		"one resource, online":        {onlineScope, "R1", "", "R1 | openid sh", ""},
		"one resource":                {offlineScope, "R1", "", all, all},
		"one resource, named first":   {offlineScope, "R1", "R1", "R1 | offline_access sh", all},
		"two resources, online":       {onlineScope, "R1 R2", "", "R1 R2 | openid sh", ""},
		"two resources":               {offlineScope, "R1 R2", "", all, all},
		"no resource":                 {offlineScope, "", "", all, all},
		"isolated and other, named":   {"openid a.read c.read offline_access", "A", "A", "A | a.read offline_access", "C | c.read offline_access openid"},
		"isolated and other, unnamed": {"openid a.read c.read offline_access", "A", "", "C | c.read offline_access openid", "C | c.read offline_access openid"},
	} {
		t.Run("code/"+name, func(t *testing.T) {
			tokens := f.redeemCode(t, codeClient, f.granted(t, codeRequest(tc.scope, tc.resources, "")).Code(), tc.resource)
			f.requireTokens(t, tc.first, tokens)
			require.Equal(t, tc.refresh != "", tokens.get("refresh_token") != "")
			if tc.refresh != "" {
				f.requireTokens(t, tc.refresh, f.refreshWith(t, codeClient, tokens.get("refresh_token"), ""))
			}
		})
	}
	for name, tc := range map[string]struct{ resources, first, refresh string }{
		"one resource":  {"R1", "R1 | offline_access sh", all},
		"two resources": {"R1 R2", "R1 R2 | offline_access openid sh", "R1 R2 | offline_access openid sh"},
		"no resource":   {"", all, all},
	} {
		t.Run("ciba/"+name, func(t *testing.T) {
			tokens := f.ciba(t, offlineScope, tc.resources)
			f.requireTokens(t, tc.first, tokens)
			f.requireTokens(t, tc.refresh, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), ""))
		})
	}
	t.Run("front channel", func(t *testing.T) {
		got := f.granted(t, request{client: hybridClient, responseType: "code token", scope: offlineScope, resources: "R1"})
		require.Equal(t, all, f.reach(t, got.AccessToken()))
	})
}

func TestIsolationKeepsUnrequestedResourcesOut(t *testing.T) {
	t.Parallel()

	f := newScene(t, []resource{{"R1", false, "sh"}, {"R2", true, "sh r2.read"}, {"R3", true, "sh"}}, nil)
	const want = "R1 | offline_access openid sh"
	tokens := f.redeemCode(t, codeClient, f.granted(t, codeRequest(offlineScope, "R1", "")).Code(), "")
	f.requireTokens(t, want, tokens)
	for range 2 {
		f.requireTokens(t, want, f.refreshWith(t, codeClient, tokens.get("refresh_token"), ""))
	}
	tokens = f.ciba(t, offlineScope, "R1")
	f.requireTokens(t, "R1 | offline_access sh", tokens)
	f.requireTokens(t, want, f.refreshWith(t, cibaClient, tokens.get("refresh_token"), ""))
	got := f.granted(t, request{client: hybridClient, responseType: "code token", scope: offlineScope, resources: "R1"})
	require.Equal(t, want, f.reach(t, got.AccessToken()))
}

func TestAudienceWithoutRequestedResourceIsUnchanged(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	const want = "R1 R2 R3 | offline_access openid sh"
	for client, tokens := range map[string]answer{
		codeClient:   f.redeemCode(t, codeClient, f.granted(t, codeRequest(offlineScope, "", "")).Code(), ""),
		cibaClient:   f.ciba(t, offlineScope, ""),
		deviceClient: f.device(t, offlineScope),
	} {
		t.Run(client, func(t *testing.T) {
			f.requireTokens(t, want, tokens)
			requireInvalidTarget(t, f.refreshWith(t, client, tokens.get("refresh_token"), "R1"))
			f.requireTokens(t, want, f.refreshWith(t, client, tokens.get("refresh_token"), ""))
		})
	}
}
