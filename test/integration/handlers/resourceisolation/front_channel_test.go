// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/pushedauth"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

// requireFront checks what the access token of the authorization response
// reaches, that the response states its scope, and that A refuses it.
func (f *scene) requireFront(t *testing.T, want string, got front) {
	t.Helper()
	reach := f.reach(t, got.AccessToken())
	require.Equal(t, want, reach)
	_, scopes, _ := strings.Cut(reach, "|")
	require.Equal(t, strings.Fields(scopes), sorted(strings.Fields(got.Scope())))
	f.requireInactive(t, "A", got.AccessToken())
}

func TestFrontChannelAccessTokenOmitsIsolatedResources(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, tc := range map[string]struct {
		request request
		want    string
	}{
		"token":                           {request{client: implicitClient, responseType: "token", scope: "a.read c.read"}, "C | c.read"},
		"id_token token":                  {request{client: implicitClient, responseType: "id_token token", scope: "openid a.read c.read"}, "C | c.read openid"},
		"id_token token, isolated only":   {request{client: implicitClient, responseType: "id_token token", scope: "openid a.read"}, "- | openid"},
		"id_token token, shared":          {request{client: implicitClient, responseType: "id_token token", scope: "openid shared"}, "- | openid"},
		"code token":                      {request{client: hybridClient, responseType: "code token", scope: "openid a.read c.read offline_access"}, "C | c.read offline_access openid"},
		"code id_token token":             {request{client: hybridClient, responseType: "code id_token token", scope: "openid a.read c.read offline_access"}, "C | c.read offline_access openid"},
		"code token, one resource":        {request{client: hybridClient, responseType: "code token", scope: "openid a.read b.read c.read", resources: "A"}, "- | openid"},
		"code token, one, offline":        {request{client: hybridClient, responseType: "code token", scope: "openid a.read c.read offline_access", resources: "A"}, "C | c.read offline_access openid"},
		"code token, two resources":       {request{client: hybridClient, responseType: "code token", scope: "openid a.read b.read c.read", resources: "A B"}, "- | openid"},
		"code id_token token, isolated+C": {request{client: hybridClient, responseType: "code id_token token", scope: "openid a.read c.read", resources: "A C"}, "C | c.read openid"},
		"after consent":                   {request{client: hybridClient, responseType: "code token", scope: "openid a.read c.read d.read", consent: "openid a.read c.read"}, "C | c.read openid"},
	} {
		t.Run(name, func(t *testing.T) {
			got := f.granted(t, tc.request)
			f.requireFront(t, tc.want, got)
			if got.Code() != "" {
				f.requireTokens(t, tc.want, f.redeemCode(t, tc.request.client, got.Code(), ""))
			}
		})
	}
}

func TestHybridCodeStillReachesIsolatedResource(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	r := request{client: hybridClient, responseType: "code token", scope: "openid a.read b.read c.read offline_access", resources: "A B"}
	tokens := f.redeemCode(t, hybridClient, f.granted(t, r).Code(), "A")
	f.requireTokens(t, "A | a.read offline_access", tokens)
	require.Equal(t, "true", f.introspect(t, "A", tokens.get("access_token")).get("active"))
	f.requireTokens(t, "B | b.read offline_access", f.refreshWith(t, hybridClient, tokens.get("refresh_token"), "B"))

	// A response without an access token states all of the granted scope.
	r.responseType = "code id_token"
	require.Equal(t, r.scope, f.granted(t, r).Scope())
}

func TestFrontChannelIdentityTokenIsUnchanged(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	credential, err := f.SigningCredentialStores[0].GetSigningCredentials(t.Context())
	require.NoError(t, err)
	for _, scope := range []string{"openid email c.read", "openid email a.read c.read"} {
		got := f.granted(t, request{client: hybridClient, responseType: "code id_token token", scope: scope})
		identity := claimsOf(t, got.IdentityToken())
		require.Equal(t, "alice", identity["sub"])
		require.Equal(t, "nonce-1", identity["nonce"])
		require.Equal(t, []string{hybridClient}, list(identity["aud"]))
		hash, err := utils.CreateHashClaimValue(got.AccessToken(), credential.Algorithm)
		require.NoError(t, err)
		require.Equal(t, hash, identity["at_hash"])
		names := []string{}
		for name := range identity {
			names = append(names, name)
		}
		require.Equal(t, []string{"at_hash", "aud", "c_hash", "exp", "iat", "iss", "nbf", "nonce", "sub"}, sorted(names))
	}
}

// refusals are requests whose access token would carry no scope.
var refusals = map[string]request{
	"requested so":             {client: implicitClient, responseType: "token", scope: "a.read"},
	"offline access requested": {client: implicitClient, responseType: "token", scope: "a.read offline_access"},
	"granted so":               {client: implicitClient, responseType: "token", scope: "a.read c.read", consent: "a.read"},
	"offline access granted":   {client: implicitClient, responseType: "token", scope: "a.read c.read", consent: "a.read offline_access"},
}

func TestFrontChannelRefusesAccessTokenWithoutScope(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, r := range refusals {
		t.Run(name, func(t *testing.T) {
			got := f.authorize(t, r)
			require.Nil(t, got.errorPage, "error page: %+v", got.errorPage)
			require.True(t, strings.HasPrefix(got.location, redirectUri+"#"), got.location)
			require.Equal(t, "invalid_target", got.Error())
			require.Equal(t, "state-1", got.State())
			require.Equal(t, f.TestServer.URL, got.Issuer())
			require.Empty(t, got.Code()+got.AccessToken()+got.IdentityToken()+got.Scope())

			r.mode = "form_post"
			posted := f.authorize(t, r)
			require.Nil(t, posted.errorPage, "error page: %+v", posted.errorPage)
			require.Contains(t, posted.body, "action='"+redirectUri+"'")
			for field, value := range map[string]string{"error": "invalid_target", "state": "state-1", "iss": f.TestServer.URL} {
				require.Contains(t, posted.body, "name='"+field+"' value='"+value+"'")
			}
			for _, field := range []string{"code", "access_token", "id_token"} {
				require.NotContains(t, posted.body, "name='"+field+"'")
			}
		})
	}

	// openid not being required, a hybrid request can be granted without it.
	f.IdentityScopes[0].Required = false
	got := f.authorize(t, request{client: hybridClient, responseType: "code id_token token", scope: "openid a.read", consent: "a.read"})
	require.Nil(t, got.errorPage)
	require.Equal(t, "invalid_target", got.Error())
	require.Empty(t, got.Code()+got.AccessToken()+got.IdentityToken())
}

func TestFrontChannelRefusalNeverRedirectsToUnverifiedAddress(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, address := range map[string]string{"not registered": "https://other.example/callback", "missing": "-", "relative": "/callback"} {
		for _, prompt := range []string{"", "none"} {
			t.Run(name+"/"+prompt, func(t *testing.T) {
				got := f.authorize(t, request{client: implicitClient, responseType: "token", scope: "a.read", redirect: address, prompt: prompt})
				require.NotNil(t, got.errorPage)
				require.NotEmpty(t, got.errorPage.Error)
				require.Empty(t, got.location)
				for _, visited := range got.visited {
					target, err := url.Parse(visited)
					require.NoError(t, err)
					require.Equal(t, strings.TrimPrefix(f.TestServer.URL, "http://"), target.Host)
					require.Equal(t, integration_common.ErrorPage, target.Path)
				}
				require.NotContains(t, got.body, "other.example")
			})
		}
	}
}

func TestPushedRequestIsConsumedOnceOnFrontChannelRefusal(t *testing.T) {
	t.Parallel()

	f := newScene(t, standardResources, func(f *scene) { f.EnablePushedAuthorization(pushedauth.Options{}) })
	r := request{client: implicitClient, responseType: "token", scope: "a.read"}
	parameters := f.push(t, r)
	got := f.browse(t, r, parameters)
	require.Nil(t, got.errorPage, "error page: %+v", got.errorPage)
	require.True(t, strings.HasPrefix(got.location, redirectUri+"#"), got.location)
	require.Equal(t, "invalid_target", got.Error())
	require.Equal(t, "state-1", got.State())

	again := f.browse(t, r, parameters)
	require.NotNil(t, again.errorPage)
	require.Empty(t, again.location)
}

func TestSilentRenewalReportsInvalidTarget(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	got := f.authorize(t, request{client: implicitClient, responseType: "token", scope: "a.read", prompt: "none"})
	require.Nil(t, got.errorPage, "error page: %+v", got.errorPage)
	require.True(t, strings.HasPrefix(got.location, redirectUri+"#"), got.location)
	require.Equal(t, "invalid_target", got.Error())
	require.Equal(t, "state-1", got.State())
}

func TestFrontChannelOmitsUnrequestedOfflineAccess(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	got := f.granted(t, request{client: implicitClient, responseType: "token", scope: "a.read c.read", consent: "a.read c.read offline_access"})
	f.requireFront(t, "C | c.read", got)
	for _, r := range []request{
		{client: implicitClient, responseType: "token", scope: "a.read", consent: "a.read offline_access"},
		{client: implicitClient, responseType: "token", scope: "a.read offline_access"},
	} {
		require.Equal(t, "invalid_target", f.authorize(t, r).Error())
	}

	code := f.granted(t, codeRequest("openid a.read c.read", "", "openid a.read c.read offline_access")).Code()
	tokens := f.redeemCode(t, codeClient, code, "")
	f.requireTokens(t, "C | c.read openid", tokens)
	require.Empty(t, tokens.get("refresh_token"))
}

func TestSharedWithNonIsolatedResourceKeepsScope(t *testing.T) {
	t.Parallel()

	f := newScene(t, []resource{{"M1", true, "mix"}, {"M2", false, "mix"}}, nil)
	got := f.granted(t, request{client: implicitClient, responseType: "id_token token", scope: "openid mix"})
	require.Equal(t, "M2 | mix openid", f.reach(t, got.AccessToken()))

	// Introspection does not look at the audience yet: it takes the token for
	// one of M1 because of the scope. This has to change to active=false with
	// the check of the audience.
	introspected := f.introspect(t, "M1", got.AccessToken())
	require.Equal(t, "true", introspected.get("active"))
	require.Equal(t, "mix", introspected.get("scope"))
}

func TestReferenceTokensFollowTheSameRules(t *testing.T) {
	t.Parallel()

	f := newScene(t, standardResources, func(f *scene) {
		for _, c := range f.Clients {
			c.AccessTokenType = wicket.AccessTokenTypeReference
		}
	})
	r := request{client: hybridClient, responseType: "code token", scope: "openid a.read s.read c.read offline_access"}
	got := f.granted(t, r)
	require.NotContains(t, got.AccessToken(), ".")
	const want = "C | c.read offline_access openid s.read"
	f.requireFront(t, want, got)
	tokens := f.redeemCode(t, hybridClient, got.Code(), "")
	f.requireTokens(t, want, tokens)
	refreshed := f.refreshWith(t, hybridClient, tokens.get("refresh_token"), "")
	f.requireTokens(t, want, refreshed)
	f.requireInactive(t, "A", refreshed.get("access_token"))
	require.Equal(t, http.StatusOK, refreshed.status)
}
