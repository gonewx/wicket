// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// The claims of an access token follow the granted APIs, in every flow that
// issues one.
func TestAccessTokenClaimsFollowTheGrantedApis(t *testing.T) {
	t.Parallel()

	flows := map[string]func(*scene, *testing.T, string) string{
		"code":     func(f *scene, t *testing.T, scope string) string { return f.codeFlow(t, scope).get("access_token") },
		"password": func(f *scene, t *testing.T, scope string) string { return f.password(t, scope).get("access_token") },
		"exchange": func(f *scene, t *testing.T, scope string) string { return f.exchange(t, scope).get("access_token") },
		"device": func(f *scene, t *testing.T, scope string) string {
			return f.deviceFlow(t, scope, strings.Fields(scope)...).get("access_token")
		},
		"implicit": func(f *scene, t *testing.T, scope string) string {
			require.NoError(t, f.LoginWithPrincipal(alice()))
			return f.authorize(t, implicitClient, "id_token token", scope, nil).accessToken
		},
		"hybrid": func(f *scene, t *testing.T, scope string) string {
			require.NoError(t, f.LoginWithPrincipal(alice()))
			return f.authorize(t, hybridClient, "code id_token token", scope, nil).accessToken
		},
	}
	for name, flow := range flows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, setup{})
			requireAccessToken(t, flow(f, t, "openid plain.read"))
			requireAccessToken(t, flow(f, t, "openid email plain.read"))
			requireAccessToken(t, flow(f, t, "openid orders.read"), "role")
			requireAccessToken(t, flow(f, t, "openid teams.read"), "role")
		})
	}
}

// A scope no enabled API lists is granted, but the claims it registers take
// effect only once an enabled API lists it.
func TestClaimsOfAScopeWithoutAnEnabledApi(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{"lonely.read", "paused.read"} {
		t.Run(scope, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, setup{})
			got := requireAccessToken(t, f.password(t, "plain.read "+scope).get("access_token"))
			require.ElementsMatch(t, []any{"plain.read", scope}, got["scope"])

			f.api("plain").Scopes = append(f.api("plain").Scopes, scope)
			requireAccessToken(t, f.password(t, "plain.read "+scope).get("access_token"), "role")
		})
	}
}

func TestResourceParameterSelectsTheRegisteredClaims(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	both := url.Values{"resource": {"urn:orders", "urn:plain"}}
	for resource, extra := range map[string][]string{"urn:plain": nil, "urn:orders": {"role"}} {
		require.NoError(t, f.LoginWithPrincipal(alice()))
		code := f.authorize(t, codeClient, "code", "openid orders.read plain.read offline_access", both).code
		first := f.redeemCode(t, codeClient, code, "resource", resource)
		got := requireAccessToken(t, first.get("access_token"), extra...)
		require.Equal(t, resource, audience(t, got))
		refreshed := f.redeem(t, codeClient, first.get("refresh_token"), "resource", resource)
		require.Equal(t, resource, audience(t, requireAccessToken(t, refreshed.get("access_token"), extra...)))
	}
}

func audience(t *testing.T, got map[string]any) any {
	t.Helper()
	if list, ok := got["aud"].([]any); ok {
		require.Len(t, list, 1)
		return list[0]
	}
	return got["aud"]
}

func TestReferenceTokenRecordAndIntrospectionCarryTheSameClaims(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	jwt := requireAccessToken(t, f.password(t, "email openid orders.read").get("access_token"), "role")
	f.client(serviceClient).AccessTokenType = wicket.AccessTokenTypeReference
	handle := f.password(t, "email openid orders.read").get("access_token")
	record, err := f.referenceTokens.GetReferenceToken(t.Context(), storage.HandleKey(storage.HandleKindReferenceToken, handle))
	require.NoError(t, err)
	stored := map[string]any{"iss": 0, "aud": 0, "exp": 0, "iat": 0, "nbf": 0}
	for _, claim := range record.Claims {
		stored[claim.Type] = claim.Value
	}
	require.Equal(t, names(jwt), names(stored))

	introspected := f.introspect(t, "orders", handle)
	require.Equal(t, true, introspected["active"])
	require.Equal(t, []any{"admin", "reader"}, introspected["role"])
	require.Subset(t, accessNames("role", "active"), names(introspected))
}

func TestClientCredentialsTokenNamesNoUser(t *testing.T) {
	t.Parallel()

	for _, unscoped := range []bool{false, true} {
		f := newScene(t, setup{unscoped: unscoped})
		got := payload(t, f.granted(t, serviceClient, "grant_type", "client_credentials", "scope", "orders.read").get("access_token"))
		require.Equal(t, []string{"aud", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope"}, names(got))
	}
}

func TestIdentityTokenOfTheCodeFlow(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	for scope, extra := range map[string][]string{"openid orders.read": nil, "openid email": {"email"}} {
		got := requireIdentityToken(t, f.codeFlow(t, scope).get("id_token"), append(extra, "nonce", "s_hash")...)
		require.Equal(t, "request-nonce", got["nonce"])
		require.Equal(t, f.TestServer.URL, got["iss"])
	}
}

func TestScopeRemovedOnTheConsentPageTakesItsClaimsAway(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	f.client(codeClient).RequireConsent = true
	require.NoError(t, f.LoginWithPrincipal(alice()))
	f.ConsentResponse = &messages.ConsentResponse{ScopesValuesConsented: []string{"openid", "plain.read"}}
	f.BrowserClient.StopRedirectingAfter = 2
	authorizeUrl, err := f.CreateAuthorizeUrl(authorizeRequest(codeClient, "code", "openid email plain.read"))
	require.NoError(t, err)
	response, err := f.BrowserClient.Get(authorizeUrl.String())
	require.NoError(t, err)
	_ = response.Body.Close()
	require.True(t, f.ConsentWasCalled)
	code := f.ParseAuthorizationResponseUrl(response.Header.Get("Location")).Code()
	require.NotEmpty(t, code)
	got := f.redeemCode(t, codeClient, code)
	requireIdentityToken(t, got.get("id_token"), "nonce", "s_hash")
	requireAccessToken(t, got.get("access_token"))
}

func TestMaxAgeRequestReceivesTheAuthenticationTime(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	now := time.Now().Unix()
	user := alice()
	user.FindFirst("auth_time").Value = now
	require.NoError(t, f.LoginWithPrincipal(user))
	code := f.authorize(t, codeClient, "code", "openid", url.Values{"max_age": {"3600"}}).code
	require.Equal(t, float64(now), payload(t, f.redeemCode(t, codeClient, code).get("id_token"))["auth_time"])
}

func TestIdentityTokenWithoutAnAccessToken(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	require.NoError(t, f.LoginWithPrincipal(alice()))
	got := payload(t, f.authorize(t, implicitClient, "id_token", "openid email", nil).identityToken)
	require.Equal(t, []string{"acr", "amr", "aud", "auth_time", "email", "exp", "iat", "iss", "nbf", "nonce", "s_hash", "sub"}, names(got))
	requireAuthentication(t, got)
}

func TestHybridFlowIdentityTokensAgree(t *testing.T) {
	t.Parallel()

	for responseType, frontHashes := range map[string][]string{
		"code id_token":       {"c_hash"},
		"code id_token token": {"c_hash", "at_hash"},
	} {
		t.Run(responseType, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, setup{})
			require.NoError(t, f.LoginWithPrincipal(alice()))
			front := f.authorize(t, hybridClient, responseType, "openid email orders.read", nil)
			if front.accessToken != "" {
				requireAccessToken(t, front.accessToken, "role")
			}
			frontToken := payload(t, front.identityToken)
			require.Equal(t, nameSet([]string{"acr", "amr", "aud", "auth_time", "email", "exp", "iat", "iss", "nbf", "nonce", "s_hash", "sub"}, frontHashes...), names(frontToken))
			backToken := requireIdentityToken(t, f.redeemCode(t, hybridClient, front.code).get("id_token"), "email", "nonce", "s_hash")
			for _, name := range []string{"iss", "sub", "auth_time", "acr", "amr", "email", "nonce"} {
				require.Equal(t, frontToken[name], backToken[name], name)
			}
		})
	}
}

func TestExchangedClaimsNeedARegistration(t *testing.T) {
	t.Parallel()

	act := map[string]any{"sub": "service", "act": map[string]any{"sub": "origin"}}
	f := newScene(t, setup{})
	f.signInGrant(alice(newClaim("department", "sales"), newClaim("act", act)))
	before := f.exchange(t, "plain.read offline_access")
	requireAccessToken(t, before.get("access_token"))
	requireAccessToken(t, f.redeem(t, serviceClient, before.get("refresh_token")).get("access_token"))

	f.api("plain").UserClaims = []string{"department", "act"}
	after := f.exchange(t, "plain.read offline_access")
	for _, token := range []string{after.get("access_token"), f.redeem(t, serviceClient, after.get("refresh_token")).get("access_token")} {
		got := requireAccessToken(t, token, "department", "act")
		require.Equal(t, "sales", got["department"])
		require.Equal(t, act, got["act"])
	}
}

// The subject helper of grant validators always writes idp, which counts as
// any other claim of the user.
func TestIdentityProviderOfTheSubjectHelperNeedsARegistration(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	f.grant.result = validators_models.NewGrantValidationResult(
		validators_models.WithGrantValidationResultSubject("alice", "pwd", time.Unix(authTime, 0), nil, "local", nil),
	)
	base := []string{"amr", "aud", "auth_time", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"}
	require.Equal(t, base, names(payload(t, f.password(t, "plain.read").get("access_token"))))
	f.api("plain").UserClaims = []string{"idp"}
	got := payload(t, f.password(t, "plain.read").get("access_token"))
	require.Equal(t, nameSet(base, "idp"), names(got))
	require.Equal(t, "local", got["idp"])
}

func TestDeviceFlowTokensFollowTheApprovedScopes(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{})
	approved := f.deviceFlow(t, "openid plain.read offline_access", "openid", "plain.read", "offline_access")
	requireAccessToken(t, approved.get("access_token"))
	requireIdentityToken(t, approved.get("id_token"))
	refreshed := f.redeem(t, deviceClient, approved.get("refresh_token"))
	requireAccessToken(t, refreshed.get("access_token"))
	requireIdentityToken(t, refreshed.get("id_token"))

	narrowed := f.deviceFlow(t, "openid email orders.read", "openid")
	got := payload(t, narrowed.get("access_token"))
	require.Equal(t, names(got), nameSet([]string{"acr", "amr", "auth_time", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"}))
	requireIdentityToken(t, narrowed.get("id_token"))
}

// While unscoped claims are allowed every token carries the whole user.
func TestUnscopedClaimsInEveryFlow(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{unscoped: true})
	for name, got := range map[string]answer{
		"code":   f.codeFlow(t, "openid plain.read"),
		"device": f.deviceFlow(t, "openid plain.read", "openid", "plain.read"),
	} {
		requireAccessToken(t, got.get("access_token"), unregistered...)
		identity := append([]string(nil), unregistered...)
		if name == "code" {
			identity = append(identity, "s_hash")
		}
		requireIdentityToken(t, got.get("id_token"), identity...)
	}
	f.signInGrant(alice(newClaim("department", "sales")))
	requireAccessToken(t, f.exchange(t, "plain.read").get("access_token"), append([]string{"department"}, unregistered...)...)
}

func TestUserinfoReadsTheProfileServiceBySubject(t *testing.T) {
	t.Parallel()

	for _, unscoped := range []bool{false, true} {
		f := newScene(t, setup{unscoped: unscoped})
		// The upstream cnf claim would make an unscoped token a bound one.
		f.signInGrant(withoutConfirmation())
		token := f.password(t, "openid email plain.read").get("access_token")

		got := f.userinfo(t, token)
		require.Equal(t, http.StatusOK, got.status, got.body)
		require.Equal(t, map[string]any{"sub": "alice", "email": "alice@example.com"}, object(t, got.body))
		require.ElementsMatch(t, []string{"sub", "email", "email_verified"}, f.profile.last.RequestedClaimTypes)
		for name, want := range map[string]any{"sub": "alice", "auth_time": float64(authTime), "acr": "high"} {
			require.EqualValues(t, want, f.profile.last.Subject.FindFirst(name).Value, name)
		}
		require.NotEmpty(t, f.profile.last.Subject.FindAll("amr"))

		f.profile.fromSubject = true
		got = f.userinfo(t, token)
		require.Equal(t, http.StatusOK, got.status, got.body)
		want := map[string]any{"sub": "alice"}
		if unscoped {
			want["email"] = "alice@example.com"
		}
		require.Equal(t, want, object(t, got.body))
	}
}
