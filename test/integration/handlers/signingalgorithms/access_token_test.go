// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signingalgorithms

import (
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
)

// newConflictScene serves c, which accepts ES384 only, and d, which accepts
// RS256 only. RS256 is the default.
func newConflictScene(t *testing.T, configure func(*scene)) *scene {
	t.Helper()
	return newScene(t, func(f *scene) {
		f.addApi("c", "ES384")
		f.addApi("d", "RS256")
		if configure != nil {
			configure(f)
		}
	}, credential(t, "RS256", "a"), credential(t, "ES384", "b"))
}

func TestAccessTokensAreSignedAsTheirApiResourcesAccept(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, nil)
	t.Run("a resource in every request", func(t *testing.T) {
		r := request{client: codeClient, responseType: "code", scope: "openid c d offline_access", resources: "c d"}
		first := f.redeem(t, codeClient, f.granted(t, r).get("code"), "c")
		requireSigned(t, "ES384", first)
		require.Equal(t, "RS256", algorithmOf(t, first.get("id_token")), "the list of an API resource is not about identity tokens")
		requireIdentityToken(t, first.get("id_token"), "RS256", map[string]string{"at_hash": first.get("access_token"), "s_hash": state})
		requireSigned(t, "RS256", f.refreshWith(t, first.get("refresh_token"), "d"))
		f.requireConflictLogged(t, codeClient, 0)
	})
	t.Run("a resource in the authorization request only", func(t *testing.T) {
		r := request{client: codeClient, responseType: "code", scope: "openid c d", resources: "c d"}
		code := f.granted(t, r).get("code")
		requireInvalidTarget(t, f.redeem(t, codeClient, code, ""))
		f.requireConflictLogged(t, codeClient, 1)
		require.Equal(t, "invalid_grant", f.redeem(t, codeClient, code, "c").get("error"))
	})
	t.Run("device code", func(t *testing.T) {
		requireInvalidTarget(t, f.device(t, "openid c d"))
		f.requireConflictLogged(t, deviceClient, 1)
		requireSigned(t, "ES384", f.device(t, "openid c"))
	})
	t.Run("ciba", func(t *testing.T) {
		id := f.openCiba(t, "openid c d", "")
		requireInvalidTarget(t, f.redeemCiba(t, id, ""))
		f.requireConflictLogged(t, cibaClient, 1)
		require.Equal(t, "invalid_grant", f.redeemCiba(t, id, "").get("error"))
		requireSigned(t, "ES384", f.redeemCiba(t, f.openCiba(t, "openid c d", "c d"), "c"))
	})
	for client, form := range map[string]url.Values{
		serviceClient:  {"grant_type": {"client_credentials"}, "scope": {"c d"}},
		passwordClient: {"grant_type": {"password"}, "username": {"alice"}, "password": {"password"}, "scope": {"c d"}},
	} {
		t.Run(client, func(t *testing.T) {
			requireInvalidTarget(t, f.tokens(t, client, "", form))
			f.requireConflictLogged(t, client, 1)
			requireSigned(t, "ES384", f.tokens(t, client, "c", form))
			requireSigned(t, "RS256", f.tokens(t, client, "d", form))
		})
	}
}

// issueOffline authorizes scope and returns the token response.
func (f *scene) issueOffline(t *testing.T, scope string) answer {
	t.Helper()
	code := f.granted(t, request{client: codeClient, responseType: "code", scope: "openid offline_access " + scope}).get("code")
	got := f.redeem(t, codeClient, code, "")
	require.Equal(t, http.StatusOK, got.status, got.body)
	return got
}

// A refresh token authorized by scope alone keeps its audience, so nothing the
// client sends resolves a conflict.
func TestRefreshTokenWaitsUntilTheListsAgree(t *testing.T) {
	t.Parallel()

	for name, update := range map[string]bool{"token issued again": false, "token assembled anew": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newConflictScene(t, func(f *scene) { f.client(codeClient).UpdateAccessTokenClaimsOnRefresh = update })
			f.api("d").AllowedAccessTokenSigningAlgorithms = nil
			first := f.issueOffline(t, "c d")
			requireSigned(t, "ES384", first)
			handle := first.get("refresh_token")

			f.api("d").AllowedAccessTokenSigningAlgorithms = []string{"RS256"}
			requireInvalidTarget(t, f.refreshWith(t, handle, ""))
			f.requireConflictLogged(t, codeClient, 1)
			requireInvalidTarget(t, f.refreshWith(t, handle, "c"))
			if !update {
				requireInvalidTarget(t, f.tokens(t, codeClient, "", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {handle}, "scope": {"openid c"}}))
				f.requireConflictLogged(t, codeClient, 1)
			}

			f.api("d").AllowedAccessTokenSigningAlgorithms = []string{"RS256", "ES384"}
			requireSigned(t, "ES384", f.refreshWith(t, handle, ""))
		})
	}
}

func TestReferenceTokensIgnoreTheListsOfApiResources(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, func(f *scene) { f.client(codeClient).AccessTokenType = wicket.AccessTokenTypeReference })
	first := f.issueOffline(t, "c d")
	require.NotContains(t, first.get("access_token"), ".")
	second := f.refreshWith(t, first.get("refresh_token"), "")
	require.Equal(t, http.StatusOK, second.status, second.body)
	require.NotContains(t, second.get("access_token"), ".")
	f.requireConflictLogged(t, codeClient, 0)

	// The client gets JWTs from now on.
	f.client(codeClient).AccessTokenType = wicket.AccessTokenTypeJwt
	requireInvalidTarget(t, f.refreshWith(t, second.get("refresh_token"), ""))
	f.requireConflictLogged(t, codeClient, 1)
	f.api("d").AllowedAccessTokenSigningAlgorithms = nil
	requireSigned(t, "ES384", f.refreshWith(t, second.get("refresh_token"), ""))
}

func TestRefreshFollowsTheCurrentLists(t *testing.T) {
	t.Parallel()

	for name, update := range map[string]bool{"token issued again": false, "token assembled anew": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newConflictScene(t, func(f *scene) { f.client(codeClient).UpdateAccessTokenClaimsOnRefresh = update })
			got := f.issueOffline(t, "orders")
			requireSigned(t, "RS256", got)

			f.api("orders").AllowedAccessTokenSigningAlgorithms = []string{"ES384"}
			got = f.refreshWith(t, got.get("refresh_token"), "")
			requireSigned(t, "ES384", got)

			handle := got.get("refresh_token")
			f.api("orders").AllowedAccessTokenSigningAlgorithms = []string{"PS256"}
			requireServerError(t, f.refreshWith(t, handle, ""))
			require.NotEmpty(t, f.logs.lines("level=ERROR", "PS256"))
			f.api("orders").AllowedAccessTokenSigningAlgorithms = []string{"ES384"}
			requireSigned(t, "ES384", f.refreshWith(t, handle, ""))
		})
	}
}

// The scope belongs to one more API resource since the refresh token was issued.
// That one is not in the audience, so its list says nothing about the token.
func TestRefreshIgnoresTheListOfAnApiResourceOutsideTheAudience(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, nil)
	got := f.issueOffline(t, "c")
	requireSigned(t, "ES384", got)
	f.api("d").Scopes = append(f.api("d").Scopes, "c")
	requireInvalidTarget(t, f.tokens(t, serviceClient, "", url.Values{"grant_type": {"client_credentials"}, "scope": {"c"}}))
	f.requireConflictLogged(t, serviceClient, 1)

	got = f.refreshWith(t, got.get("refresh_token"), "")
	requireSigned(t, "ES384", got)
	require.Equal(t, []any{identifier("c")}, decodePart(t, got.get("access_token"), 1)["aud"])
	f.requireConflictLogged(t, codeClient, 0)
}

// The API resource stays in the audience of the saved token while it is
// disabled, so it still decides how the token is signed.
func TestRefreshHonorsTheListOfADisabledApiResource(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, nil)
	got := f.issueOffline(t, "c")
	requireSigned(t, "ES384", got)
	c := f.api("c")
	c.Enabled = false
	got = f.refreshWith(t, got.get("refresh_token"), "")
	requireSigned(t, "ES384", got)
	require.Equal(t, []any{identifier("c")}, decodePart(t, got.get("access_token"), 1)["aud"])

	// Removed: nothing says any more what it accepts.
	c.Name = "https://api.example/renamed"
	requireSigned(t, "RS256", f.refreshWith(t, got.get("refresh_token"), ""))
}

func TestRefreshFailsWhileTheResourceStoreDoes(t *testing.T) {
	t.Parallel()

	var broken atomic.Bool
	f := newConflictScene(t, func(f *scene) {
		f.endpoints[integration_common.TokenEndpoint] = func(p godi.Provider) (hosting.EndpointHandler, error) {
			logger := godi.GetRequired[*slog.Logger](p)
			return handlers.NewTokenHandlerWithOptions(
				godi.GetRequired[validators.ClientSecretValidator](p),
				godi.GetRequired[validators.TokenRequestValidator](p),
				responses_impl.NewTokenResponseGenerator(
					godi.GetRequired[services.SystemClock](p),
					godi.GetRequired[services.TokenService](p),
					godi.GetRequired[services.RefreshTokenService](p),
					godi.GetRequired[validators.ScopeParser](p),
					resourceStore{ResourceStore: godi.GetRequired[storage.ResourceStore](p), broken: &broken},
					godi.GetRequired[storage.ClientStore](p),
					logger,
				),
				godi.GetRequired[*config_options.WicketOptions](p),
				logger,
			), nil
		}
	})
	got := f.issueOffline(t, "c orders")
	requireSigned(t, "ES384", got)
	handle := got.get("refresh_token")
	// Only the audience of the saved token still names it.
	f.api("c").Enabled = false

	broken.Store(true)
	requireServerError(t, f.refreshWith(t, handle, ""))
	broken.Store(false)
	requireSigned(t, "ES384", f.refreshWith(t, handle, ""))
}

func TestFreezeSaysWhichRequestsForApiResourcesFail(t *testing.T) {
	t.Parallel()

	const text = "requests for its JWT access tokens (not reference tokens) fail until a key of it exists"
	f := newScene(t, func(f *scene) {
		f.addApi("c", "ES384")
		f.addApi("d", "RS256")
		f.SigningCredentialStores = []storage.SigningCredentialStore{&hostStore{current: credential(t, "RS256", "a")}}
		f.ApiResources = append(f.ApiResources, (*storage_models.ApiResource)(nil))
	}, credential(t, "RS256", "a"))
	require.Len(t, f.logs.lines(text), 1)
	require.Len(t, f.logs.lines("level=WARN", text, "apiResource="+identifier("c"), "required=[ES384]", "available=[RS256]"), 1)

	requireServerError(t, f.tokens(t, serviceClient, "", url.Values{"grant_type": {"client_credentials"}, "scope": {"c"}}))
	f.client(serviceClient).AccessTokenType = wicket.AccessTokenTypeReference
	got := f.tokens(t, serviceClient, "", url.Values{"grant_type": {"client_credentials"}, "scope": {"c"}})
	require.Equal(t, http.StatusOK, got.status, got.body)
}
