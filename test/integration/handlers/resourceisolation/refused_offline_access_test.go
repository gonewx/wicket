// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Resources a request did not name are part of it only because of
// offline_access, so they leave the grant when the user refuses that scope.
func TestRefusedOfflineAccessLeavesOutUnnamedResources(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, tc := range map[string]struct {
		scope, resources, consent string
		// granted is the scope of the grant, want what a token reaches that
		// names no resource.
		granted, want string
	}{
		"named and unnamed":         {"openid a.read c.read offline_access", "A", "openid a.read c.read", "openid a.read", "- | openid"},
		"unnamed only":              {"openid a.read c.read offline_access", "A", "openid c.read", "openid", "- | openid"},
		"shared scope":              {"openid sh offline_access", "R1", "openid sh", "openid sh", "R1 | openid sh"},
		"scope of no resource":      {"openid a.read c.read s.read offline_access", "A", "openid c.read s.read", "openid s.read", "- | openid s.read"},
		"offline access granted":    {"openid a.read c.read offline_access", "A", "openid c.read offline_access", "openid c.read offline_access", "C | c.read offline_access openid"},
		"every resource is named":   {"openid a.read c.read offline_access", "A C", "openid a.read c.read", "openid a.read c.read", "C | c.read openid"},
		"request names no resource": {"openid a.read c.read offline_access", "", "openid a.read c.read", "openid a.read c.read", "C | c.read openid"},
	} {
		t.Run(name, func(t *testing.T) {
			r := codeRequest(tc.scope, tc.resources, tc.consent)
			got := f.granted(t, r)
			require.Equal(t, sorted(strings.Fields(tc.granted)), sorted(strings.Fields(got.Scope())))
			f.requireTokens(t, tc.want, f.redeemCode(t, codeClient, got.Code(), ""))

			r.client, r.responseType = hybridClient, "code token"
			got = f.granted(t, r)
			f.requireFront(t, tc.want, got)
			f.requireTokens(t, tc.want, f.redeemCode(t, hybridClient, got.Code(), ""))
			if strings.Contains(tc.granted, "a.read") && tc.resources != "" {
				f.requireTokens(t, "A | a.read", f.redeemCode(t, hybridClient, f.granted(t, r).Code(), "A"))
			}
		})
	}
}

// An API resource may list an identity scope among its own; the scope stays in
// the grant when that resource leaves it.
func TestIdentityScopeStaysWhenAResourceThatListsItIsLeftOut(t *testing.T) {
	t.Parallel()

	f := newScene(t, standardResources, func(f *scene) {
		api := f.api("C")
		api.Scopes = append(api.Scopes, "openid")
	})
	r := codeRequest("openid a.read c.read offline_access", "A", "openid a.read c.read")
	t.Run("code", func(t *testing.T) {
		got := f.granted(t, r)
		require.Equal(t, "openid a.read", got.Scope())
		f.requireTokens(t, "- | openid", f.redeemCode(t, codeClient, got.Code(), ""))
	})
	t.Run("code token", func(t *testing.T) {
		r := r
		r.client, r.responseType = hybridClient, "code token"
		got := f.granted(t, r)
		f.requireFront(t, "- | openid", got)
		f.requireTokens(t, "- | openid", f.redeemCode(t, hybridClient, got.Code(), ""))
	})
}

// A grant without any scope is a refusal, told to the client.
func TestConsentThatLeavesNoScopeIsAccessDenied(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	unnamed := request{client: codeClient, responseType: "code", scope: "a.read c.read offline_access", resources: "A", consent: "c.read"}
	hybrid := unnamed
	hybrid.client, hybrid.responseType, hybrid.scope = hybridClient, "code token", "openid a.read c.read offline_access"
	// Otherwise the user could not refuse openid.
	f.IdentityScopes[0].Required = false
	for name, tc := range map[string]struct {
		request   request
		separator string
	}{
		"code":                       {unnamed, "?"},
		"code token":                 {hybrid, "#"},
		"code, scope not requested":  {request{client: codeClient, responseType: "code", scope: "a.read", consent: "c.read"}, "?"},
		"token, scope not requested": {request{client: implicitClient, responseType: "token", scope: "c.read", consent: "a.read"}, "#"},
		"token, offline access":      {request{client: implicitClient, responseType: "token", scope: "c.read", consent: "offline_access"}, "#"},
	} {
		t.Run(name, func(t *testing.T) {
			r := tc.request
			got := f.authorize(t, r)
			require.Nil(t, got.errorPage, "error page: %+v", got.errorPage)
			require.True(t, strings.HasPrefix(got.location, redirectUri+tc.separator), got.location)
			require.Equal(t, "access_denied", got.Error())
			require.Equal(t, "state-1", got.State())
			require.Equal(t, f.TestServer.URL, got.Issuer())
			require.Empty(t, got.Code()+got.AccessToken()+got.Scope())

			r.mode = "form_post"
			posted := f.authorize(t, r)
			require.Nil(t, posted.errorPage, "error page: %+v", posted.errorPage)
			require.Contains(t, posted.body, "action='"+redirectUri+"'")
			require.Contains(t, posted.body, "name='error' value='access_denied'")
			for _, field := range []string{"code", "access_token"} {
				require.NotContains(t, posted.body, "name='"+field+"'")
			}
		})
	}
}
