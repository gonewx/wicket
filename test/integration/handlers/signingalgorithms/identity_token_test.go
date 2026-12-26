// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signingalgorithms

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/tokens"
)

var everyFrontChannelToken = request{client: hybridClient, responseType: "code id_token token", scope: "openid orders"}

// requireHybrid checks the identity token of an authorization response that
// carries a code and an access token.
func requireHybrid(t *testing.T, got front, algorithm string) {
	t.Helper()
	requireIdentityToken(t, got.get("id_token"), algorithm, map[string]string{
		"at_hash": got.get("access_token"), "c_hash": got.get("code"), "s_hash": state,
	})
}

func TestTheListOfTheClientDecidesHowItsIdentityTokensAreSigned(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		credentials [][2]string
		allowed     []string
		want        string
	}{
		"ES384 only, RS256 has the smaller key id": {[][2]string{{"RS256", "a"}, {"ES384", "z"}}, []string{"ES384"}, "ES384"},
		"RS256 only, ES384 has the smaller key id": {[][2]string{{"ES384", "a"}, {"RS256", "z"}}, []string{"RS256"}, "RS256"},
		"an empty entry is no restriction":         {[][2]string{{"RS256", "a"}, {"ES384", "z"}}, []string{""}, "RS256"},
		"the order of the list has no meaning":     {[][2]string{{"RS256", "a"}, {"ES384", "z"}}, []string{"ES384", "RS256"}, "RS256"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var credentials []*tokens.SigningCredentials
			for _, c := range tc.credentials {
				credentials = append(credentials, credential(t, c[0], c[1]))
			}
			f := newScene(t, func(f *scene) {
				for _, client := range f.Clients {
					client.AllowedIdentityTokenSigningAlgorithms = tc.allowed
				}
			}, credentials...)
			first := tc.credentials[0][0]

			code := f.granted(t, request{client: codeClient, responseType: "code", scope: "openid orders offline_access"}).get("code")
			got := f.redeem(t, codeClient, code, "")
			require.Equal(t, http.StatusOK, got.status, got.body)
			requireIdentityToken(t, got.get("id_token"), tc.want, map[string]string{"at_hash": got.get("access_token"), "s_hash": state})
			require.Equal(t, first, algorithmOf(t, got.get("access_token")), "the list of a client is not about access tokens")

			got = f.refreshWith(t, got.get("refresh_token"), "")
			require.Equal(t, http.StatusOK, got.status, got.body)
			requireIdentityToken(t, got.get("id_token"), tc.want, map[string]string{"at_hash": got.get("access_token")})

			requireHybrid(t, f.granted(t, everyFrontChannelToken), tc.want)
			implicit := f.granted(t, request{client: implicitClient, responseType: "id_token", scope: "openid"})
			requireIdentityToken(t, implicit.get("id_token"), tc.want, map[string]string{"s_hash": state})
		})
	}
}

func TestNoIdentityTokenIsSignedOutsideTheListOfTheClient(t *testing.T) {
	t.Parallel()

	f := newScene(t, func(f *scene) {
		for _, client := range f.Clients {
			client.AllowedIdentityTokenSigningAlgorithms = []string{"ES384"}
		}
	}, credential(t, "RS256", "a"))
	// Without the hash of the state nothing but the identity token needs a
	// credential of the listed algorithm.
	f.Options.EmitStateHash = false

	code := f.granted(t, request{client: codeClient, responseType: "code", scope: "openid"}).get("code")
	requireServerError(t, f.redeem(t, codeClient, code, ""))
	require.Len(t, f.logs.lines("level=ERROR", codeClient, "ES384"), 1)

	refused := f.authorize(t, request{client: implicitClient, responseType: "id_token", scope: "openid"})
	require.Empty(t, refused.get("id_token"))
	require.NotNil(t, refused.errorPage, "visited %v", refused.visited)
	require.NotEmpty(t, f.logs.lines("level=ERROR", implicitClient, "ES384"))
}

// The host replaces its credential while a request runs.
func TestOneRequestSignsWithOneCredential(t *testing.T) {
	t.Parallel()

	for reads := 1; reads <= 5; reads++ {
		t.Run(fmt.Sprintf("changed after read %d", reads), func(t *testing.T) {
			t.Parallel()
			former := credential(t, "RS256", "a")
			f := newScene(t, nil, former)
			store := f.stores[0]

			code := f.granted(t, request{client: codeClient, responseType: "code", scope: "openid orders"}).get("code")
			store.changeAfter(reads, credential(t, "ES384", "z"))
			got := f.redeem(t, codeClient, code, "")
			require.Equal(t, http.StatusOK, got.status, got.body)
			require.Equal(t, 1, store.readCount(), "reads of the store in one token request")
			requireIdentityToken(t, got.get("id_token"), "RS256", map[string]string{"at_hash": got.get("access_token"), "s_hash": state})

			store.use(former)
			store.changeAfter(reads, credential(t, "ES384", "z"))
			hybrid := f.granted(t, everyFrontChannelToken)
			require.Equal(t, 1, store.readCount(), "reads of the store in one authorization request")
			requireHybrid(t, hybrid, "RS256")

			// The next request uses what the store holds by then.
			store.use(credential(t, "ES384", "z"))
			requireHybrid(t, f.granted(t, everyFrontChannelToken), "ES384")
		})
	}
}

// The hash of the state is computed when the code is issued, and the state is
// not known any more when it is redeemed.
func TestStateHashIsLeftOutWhenTheHashSizeChanged(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		from, to string
		kept     bool
	}{
		"to a longer hash":       {"RS256", "ES384", false},
		"to a shorter hash":      {"ES384", "RS256", false},
		"to a hash of that size": {"RS256", "ES256", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, nil, credential(t, tc.from, "a"))
			code := f.granted(t, request{client: codeClient, responseType: "code", scope: "openid orders"}).get("code")
			f.stores[0].use(credential(t, tc.to, "z"))
			got := f.redeem(t, codeClient, code, "")
			require.Equal(t, http.StatusOK, got.status, got.body)
			hashed := map[string]string{"at_hash": got.get("access_token")}
			if tc.kept {
				hashed["s_hash"] = state
			}
			requireIdentityToken(t, got.get("id_token"), tc.to, hashed)

			warnings := f.logs.lines("level=WARN", "s_hash")
			if tc.kept {
				require.Empty(t, warnings)
				return
			}
			require.Len(t, warnings, 1)
			require.Contains(t, warnings[0], "clientId="+codeClient)
			require.Contains(t, warnings[0], "algorithm="+tc.to)
		})
	}
}
