// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
)

func TestScopesOfUnselectedResourcesAreDropped(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, tc := range map[string]struct {
		scope, resources string
		granted          string
		want             string
		wantFor          map[string]string
	}{
		"isolated resource": {
			scope: "openid c.read a.read", resources: "C",
			granted: "openid c.read", want: "C | c.read openid",
			wantFor: map[string]string{"C": "C | c.read"},
		},
		"isolated resource, offline": {
			scope: "openid c.read a.read offline_access", resources: "C",
			granted: "openid c.read offline_access", want: "C | c.read offline_access openid",
			wantFor: map[string]string{"C": "C | c.read offline_access"},
		},
		"other resource": {
			scope: "openid a.read c.read", resources: "A",
			granted: "openid a.read", want: "- | openid",
			wantFor: map[string]string{"A": "A | a.read"},
		},
		// With offline_access the resources that are not isolated are
		// selected as well.
		"other resource, offline": {
			scope: "openid a.read c.read offline_access", resources: "A",
			granted: "openid a.read c.read offline_access", want: "C | c.read offline_access openid",
			wantFor: map[string]string{"A": "A | a.read offline_access"},
		},
		"identity scope and scope of no resource": {
			scope: "openid email c.read s.read a.read", resources: "C",
			granted: "openid email c.read s.read", want: "C | c.read email openid s.read",
			wantFor: map[string]string{"C": "C | c.read"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := codeRequest(tc.scope, tc.resources, "")
			got := f.granted(t, r)
			require.Equal(t, tc.granted, got.Scope())
			tokens := f.redeemCode(t, codeClient, got.Code(), "")
			f.requireTokens(t, tc.want, tokens)
			f.requireInactive(t, "A", tokens.get("access_token"))
			if handle := tokens.get("refresh_token"); handle != "" {
				tokens = f.refreshWith(t, codeClient, handle, "")
				f.requireTokens(t, tc.want, tokens)
				f.requireInactive(t, "A", tokens.get("access_token"))
			}
			for resource, want := range tc.wantFor {
				tokens := f.redeemCode(t, codeClient, f.granted(t, r).Code(), resource)
				f.requireTokens(t, want, tokens)
				if handle := tokens.get("refresh_token"); handle != "" {
					f.requireTokens(t, want, f.refreshWith(t, codeClient, handle, resource))
				}
			}

			r.client, r.responseType = hybridClient, "code token"
			f.requireFront(t, tc.want, f.granted(t, r))
		})
	}
}

func TestScopeOutsideEveryResourceSurvivesIsolation(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	const scope = "openid a.read s.read c.read offline_access"
	const want = "C | c.read offline_access openid s.read"
	for name, tc := range map[string]struct {
		client string
		first  func(t *testing.T) answer
	}{
		"code": {codeClient, func(t *testing.T) answer {
			return f.redeemCode(t, codeClient, f.granted(t, codeRequest(scope, "", "")).Code(), "")
		}},
		"device": {deviceClient, func(t *testing.T) answer { return f.device(t, scope) }},
		"ciba":   {cibaClient, func(t *testing.T) answer { return f.ciba(t, scope, "") }},
	} {
		t.Run(name, func(t *testing.T) {
			tokens := tc.first(t)
			f.requireTokens(t, want, tokens)
			f.requireTokens(t, want, f.refreshWith(t, tc.client, tokens.get("refresh_token"), ""))
		})
	}
	t.Run("front channel", func(t *testing.T) {
		f.requireFront(t, "C | c.read openid s.read", f.granted(t, request{client: implicitClient, responseType: "id_token token", scope: "openid a.read s.read c.read"}))
		f.requireFront(t, "- | s.read", f.granted(t, request{client: implicitClient, responseType: "token", scope: "a.read s.read"}))
	})
	t.Run("client credentials", func(t *testing.T) {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"a.read s.read c.read"}}
		f.requireTokens(t, "C | c.read s.read", f.tokens(t, serviceClient, "", form))
		f.requireTokens(t, "C | c.read s.read", f.tokens(t, serviceClient, "", url.Values{"grant_type": {"client_credentials"}}))
		f.requireTokens(t, "A | a.read", f.tokens(t, serviceClient, "A", form))
	})
}

func TestClientsWithoutIsolationKeepTheirTokens(t *testing.T) {
	t.Parallel()

	open := []resource{{"C", false, "c.read"}, {"D", false, "d.read"}, {"R1", false, "sh"}, {"R2", false, "sh"}}
	f := newScene(t, open, nil)
	for name, tc := range map[string]struct {
		request  request
		resource string
		granted  string
		want     string
	}{
		"no resource":                 {codeRequest("openid c.read d.read s.read", "", ""), "", "openid c.read d.read s.read", "C D | c.read d.read openid s.read"},
		"no resource, offline":        {codeRequest("openid c.read d.read offline_access", "", ""), "", "openid c.read d.read offline_access", "C D | c.read d.read offline_access openid"},
		"other scope is dropped":      {codeRequest("openid c.read d.read", "C", ""), "", "openid c.read", "C | c.read openid"},
		"other scope, offline":        {codeRequest("openid c.read d.read offline_access", "C", ""), "", "openid c.read d.read offline_access", "C D | c.read d.read offline_access openid"},
		"named at the token endpoint": {codeRequest("openid c.read d.read offline_access", "C D", ""), "D", "openid c.read d.read offline_access", "D | d.read offline_access"},
		"shared scope":                {codeRequest("openid sh", "R1", ""), "", "openid sh", "R1 | openid sh"},
		"consent in part":             {codeRequest("openid c.read d.read", "", "openid c.read"), "", "openid c.read", "C | c.read openid"},
	} {
		t.Run(name, func(t *testing.T) {
			got := f.granted(t, tc.request)
			require.Equal(t, tc.granted, got.Scope())
			tokens := f.redeemCode(t, codeClient, got.Code(), tc.resource)
			f.requireTokens(t, tc.want, tokens)
			if handle := tokens.get("refresh_token"); handle != "" {
				f.requireTokens(t, tc.want, f.refreshWith(t, codeClient, handle, tc.resource))
			}
		})
	}
	t.Run("front channel", func(t *testing.T) {
		got := f.granted(t, request{client: implicitClient, responseType: "id_token token", scope: "openid c.read d.read s.read"})
		require.Equal(t, "openid c.read d.read s.read", got.Scope())
		require.Equal(t, "C D | c.read d.read openid s.read", f.reach(t, got.AccessToken()))
		got = f.granted(t, request{client: hybridClient, responseType: "code token", scope: "openid c.read d.read offline_access"})
		require.Equal(t, "openid c.read d.read offline_access", got.Scope())
		require.Equal(t, "C D | c.read d.read offline_access openid", f.reach(t, got.AccessToken()))
	})
	t.Run("ciba and device", func(t *testing.T) {
		f.requireTokens(t, "C D | c.read d.read openid", f.ciba(t, "openid c.read d.read", ""))
		f.requireTokens(t, "C D | c.read d.read openid", f.device(t, "openid c.read d.read"))
	})
}

func TestDeviceGrantStaysIsolated(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	opened := f.post(t, "/"+wicket.ProtocolRoutePathsDeviceAuthorization, deviceClient, url.Values{"scope": {"openid a.read"}, "resource": identifiers("A")})
	require.NotEmpty(t, opened.get("device_code"), "the resource parameter is ignored: %s", opened.body)

	tokens := f.device(t, "openid a.read c.read offline_access")
	f.requireTokens(t, "C | c.read offline_access openid", tokens)
	f.requireInactive(t, "A", tokens.get("access_token"))
	requireInvalidTarget(t, f.refreshWith(t, deviceClient, tokens.get("refresh_token"), "A"))
	f.requireTokens(t, "C | c.read offline_access openid", f.refreshWith(t, deviceClient, tokens.get("refresh_token"), ""))
}
