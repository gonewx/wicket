// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestRefreshStaysRestrictedWhenStoreReturnsEmptyResources(t *testing.T) {
	t.Parallel()

	const scope = "openid a.read c.read offline_access"
	const want = "C | c.read offline_access openid"
	for name, empty := range map[string]bool{"nil": false, "empty": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := standardScene(t)
			f.codes.emptyForNil = empty
			check := func(client string, tokens answer) {
				t.Helper()
				f.requireTokens(t, want, tokens)
				handle := tokens.get("refresh_token")
				require.Equal(t, []string{}, f.storedRefresh(t, handle).AuthorizedResourceGaps)
				requireInvalidTarget(t, f.refreshWith(t, client, handle, "A"))
				requireInvalidTarget(t, f.refreshWith(t, client, handle, "C"))
				f.requireTokens(t, want, f.refreshWith(t, client, handle, ""))
			}
			check(codeClient, f.redeemCode(t, codeClient, f.granted(t, codeRequest(scope, "", "")).Code(), ""))

			id := f.openCiba(t, scope, "")
			f.approveCiba(t, id, func(r *storage_models.BackchannelAuthenticationRequest) {
				r.RequestedResourceGaps = nil
				if empty {
					r.RequestedResourceGaps = []string{}
				}
			})
			check(cibaClient, f.redeemCiba(t, id, ""))
		})
	}
}

func scopeClaim(value string) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType("scope"), claims.WithClaimValue(value))
}

// saveScope adds scope to the access token saved with the refresh token under
// handle for requests without a resource.
func saveScope(token *storage_models.RefreshToken, scope string) {
	saved := *token.GetAccessToken("")
	saved.Claims = append(slices.Clone(saved.Claims), scopeClaim(scope))
	token.AccessTokens = map[string]*storage_models.Token{"": &saved}
}

func TestRefreshDropsSavedScopesNoLongerGranted(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	tokens := f.redeemCode(t, codeClient, f.granted(t, codeRequest("openid c.read offline_access", "C", "")).Code(), "")
	handle := tokens.get("refresh_token")
	// What versions before this rule stored for the scope "openid c.read
	// a.read offline_access".
	f.storeRefresh(t, handle, func(token *storage_models.RefreshToken) {
		token.AuthorizedScopes = []string{"openid", "c.read", "a.read", "offline_access"}
		saveScope(token, "a.read")
	})
	for range 2 {
		refreshed := f.refreshWith(t, codeClient, handle, "")
		f.requireTokens(t, "C | c.read offline_access openid", refreshed)
		f.requireInactive(t, "A", refreshed.get("access_token"))
	}
	require.Contains(t, f.storedRefresh(t, handle).AuthorizedScopes, "a.read", "the record is not rewritten")
}

func TestRefreshKeepsHostScopesAndAudience(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	tokens := f.redeemCode(t, codeClient, f.granted(t, codeRequest("openid c.read d.read offline_access", "", "")).Code(), "")
	handle := tokens.get("refresh_token")
	f.storeRefresh(t, handle, func(token *storage_models.RefreshToken) {
		saveScope(token, "host.scope")
		token.GetAccessToken("").Audiences = append(slices.Clone(token.GetAccessToken("").Audiences), identifier("HOST"))
	})
	refreshed := f.refreshWith(t, codeClient, handle, "")
	require.Equal(t, "C D HOST | c.read d.read host.scope offline_access openid", f.reach(t, refreshed.get("access_token")))

	// Isolating C takes its scope away; the saved audience stays.
	f.api("C").RequireResourceGap = true
	refreshed = f.refreshWith(t, codeClient, handle, "")
	require.Equal(t, "C D HOST | d.read host.scope offline_access openid", f.reach(t, refreshed.get("access_token")))
	require.Equal(t, "openid d.read offline_access", refreshed.get("scope"))
	f.requireInactive(t, "C", refreshed.get("access_token"))

	f.client(codeClient).UpdateAccessTokenClaimsOnRefresh = true
	f.requireTokens(t, "D | d.read offline_access openid", f.refreshWith(t, codeClient, handle, ""))
}

func TestRefreshOfRecordsWithoutResourcesIsUnchanged(t *testing.T) {
	t.Parallel()

	const want = "C | c.read offline_access openid"
	f := standardScene(t)
	for name, resources := range map[string][]string{"nil": nil, "empty": {}} {
		for saving, saved := range map[string]bool{"saved token": true, "no saved token": false} {
			t.Run(name+"/"+saving, func(t *testing.T) {
				tokens := f.redeemCode(t, codeClient, f.granted(t, codeRequest("openid a.read c.read offline_access", "", "")).Code(), "")
				handle := tokens.get("refresh_token")
				f.storeRefresh(t, handle, func(token *storage_models.RefreshToken) {
					token.AuthorizedResourceGaps = resources
					if !saved {
						token.AccessTokens = map[string]*storage_models.Token{}
					}
				})
				for range 2 {
					f.requireTokens(t, want, f.refreshWith(t, codeClient, handle, ""))
				}
				named := f.refreshWith(t, codeClient, handle, "A")
				if resources == nil {
					f.requireTokens(t, "A | a.read offline_access", named)
				} else {
					requireInvalidTarget(t, named)
				}
			})
		}
	}
}
