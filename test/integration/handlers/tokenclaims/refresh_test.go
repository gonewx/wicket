// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// storeWide writes a refresh token as v0.16.0 stored it: the saved access
// token carries every claim of subject.
func (f *scene) storeWide(t *testing.T, handle, client, scope string, subject *claims.ClaimsPrincipal) {
	t.Helper()
	list := append([]*claims.Claim{}, subject.Claims()...)
	list = append(list, newClaim("client_id", client), newClaim("jti", "saved-jti"))
	audiences := []string{}
	for _, value := range strings.Fields(scope) {
		list = append(list, newClaim("scope", value))
		if name, ok := strings.CutSuffix(value, ".read"); ok {
			audiences = append(audiences, "urn:"+name)
		}
	}
	refresh := storage_models.NewRefreshToken()
	refresh.ClientId = client
	refresh.Subject = subject
	refresh.AuthorizedScopes = strings.Fields(scope)
	refresh.CreationTime = time.Now().UTC()
	refresh.Lifetime = 3600
	refresh.SetAccessToken(&storage_models.Token{
		Type: wicket.TokenTypesAccessToken, ClientId: client, Issuer: f.TestServer.URL, Audiences: audiences,
		CreationTime: time.Now().UTC(), Lifetime: 3600, IncludeJwtId: true, Claims: list,
	}, "")
	require.NoError(t, f.refreshTokens.StoreRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, handle), refresh))
}

func (f *scene) stored(t *testing.T, handle string) *storage_models.RefreshToken {
	t.Helper()
	record, err := f.refreshTokens.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, handle))
	require.NoError(t, err)
	return record
}

// accessClaims returns the claims of an access token of either form.
func (f *scene) accessClaims(t *testing.T, token string) []string {
	t.Helper()
	if strings.Count(token, ".") == 2 {
		return names(payload(t, token))
	}
	record, err := f.referenceTokens.GetReferenceToken(context.Background(), storage.HandleKey(storage.HandleKindReferenceToken, token))
	require.NoError(t, err)
	got := map[string]any{"iss": 0, "aud": 0, "exp": 0, "iat": 0, "nbf": 0}
	for _, claim := range record.Claims {
		got[claim.Type] = claim.Value
	}
	return names(got)
}

func TestFirstRefreshOfAWideRecordNarrowsTheToken(t *testing.T) {
	t.Parallel()

	for _, consumption := range []services.RefreshTokenConsumption{services.RefreshTokenKeptOnRedemption, services.RefreshTokenRemovedOnRedemption, services.RefreshTokenMarkedOnRedemption} {
		for form, tokenType := range map[string]wicket.AccessTokenType{"jwt": wicket.AccessTokenTypeJwt, "reference": wicket.AccessTokenTypeReference} {
			for updating, update := range map[string]bool{"saved": false, "reassembled": true} {
				t.Run(consumption.String()+"/"+form+"/"+updating, func(t *testing.T) {
					t.Parallel()
					f := newScene(t, setup{consumption: consumption})
					client := f.client(codeClient)
					client.AccessTokenType = tokenType
					client.UpdateAccessTokenClaimsOnRefresh = update
					for scope, extra := range map[string][]string{
						"openid plain.read offline_access":       nil,
						"openid email plain.read offline_access": nil,
						"openid orders.read offline_access":      {"role"},
					} {
						handle := "wide " + scope
						f.storeWide(t, handle, codeClient, scope, alice())
						before := f.stored(t, handle)
						for range 2 {
							got := f.redeem(t, codeClient, handle)
							require.Equal(t, accessNames(extra...), f.accessClaims(t, got.get("access_token")))
							next := got.get("refresh_token")
							if consumption.Rotates() {
								require.NotEqual(t, handle, next)
							}
							handle = next
							after := f.stored(t, handle)
							require.Equal(t, before.Subject, after.Subject)
							if !update {
								require.Equal(t, before.AccessTokens, after.AccessTokens)
							}
						}
					}
				})
			}
		}
	}
}

// The device and the CIBA client redeem the wide records of their grants under
// the same rule.
func TestFirstRefreshOfAWideRecordOfOtherGrants(t *testing.T) {
	t.Parallel()

	for _, client := range []string{deviceClient, cibaClient} {
		for form, tokenType := range map[string]wicket.AccessTokenType{"jwt": wicket.AccessTokenTypeJwt, "reference": wicket.AccessTokenTypeReference} {
			for updating, update := range map[string]bool{"saved": false, "reassembled": true} {
				t.Run(client+"/"+form+"/"+updating, func(t *testing.T) {
					t.Parallel()
					f := newScene(t, setup{})
					f.client(client).AccessTokenType = tokenType
					f.client(client).UpdateAccessTokenClaimsOnRefresh = update
					for scope, want := range map[string]struct{ access, identity []string }{
						"openid plain.read offline_access":       {},
						"openid email plain.read offline_access": {identity: []string{"email"}},
						"openid orders.read offline_access":      {access: []string{"role"}},
					} {
						handle := "wide " + scope
						f.storeWide(t, handle, client, scope, alice())
						before := f.stored(t, handle)
						got := f.redeem(t, client, handle)
						require.Equal(t, accessNames(want.access...), f.accessClaims(t, got.get("access_token")))
						requireIdentityToken(t, got.get("id_token"), want.identity...)
						after := f.stored(t, got.get("refresh_token"))
						require.Equal(t, before.Subject, after.Subject)
						if !update {
							require.Equal(t, before.AccessTokens, after.AccessTokens)
						}
					}
				})
			}
		}
	}
}

func TestRefreshedIdentityTokenKeepsItsClaims(t *testing.T) {
	t.Parallel()

	for scope, extra := range map[string][]string{"openid orders.read offline_access": nil, "openid email offline_access": {"email"}} {
		f := newScene(t, setup{})
		first := f.codeFlow(t, scope)
		before := requireIdentityToken(t, first.get("id_token"), append(extra, "nonce", "s_hash")...)
		after := requireIdentityToken(t, f.redeem(t, codeClient, first.get("refresh_token")).get("id_token"), extra...)
		for _, name := range []string{"iss", "sub", "aud", "auth_time"} {
			require.Equal(t, before[name], after[name], name)
		}
	}
}

func TestRefreshTokenRecordsTheSession(t *testing.T) {
	t.Parallel()

	for _, unscoped := range []bool{false, true} {
		f := newScene(t, setup{bindSessions: true, unscoped: unscoped})
		f.signInGrant(alice(newClaim("sid", "s1")))
		got := f.password(t, "plain.read offline_access")
		require.Equal(t, "s1", payload(t, got.get("access_token"))["sid"])
		require.Equal(t, "s1", f.stored(t, got.get("refresh_token")).SessionId)

		// A browser session overrides the sid of the subject.
		f.Options.ServerSideSessions.Enabled = true
		f.Options.ServerSideSessions.CookieSecure = false
		require.NoError(t, f.LoginWithPrincipal(alice(newClaim("sid", "s1"))))
		signedIn := f.redeemCode(t, codeClient, f.authorize(t, codeClient, "code", "openid plain.read offline_access", nil).code)
		sid := payload(t, signedIn.get("access_token"))["sid"]
		require.NotEmpty(t, sid)
		require.NotEqual(t, "s1", sid)
		require.Equal(t, sid, payload(t, signedIn.get("id_token"))["sid"])
		require.Equal(t, sid, f.stored(t, signedIn.get("refresh_token")).SessionId)
	}
}

// The transition switch can be turned on and off again: the stored records
// stay as they are, each refresh follows the current setting.
func TestRefreshFollowsTheCurrentSetting(t *testing.T) {
	t.Parallel()

	scoped := newScene(t, setup{})
	share := func(f *scene) {
		f.refreshTokens = scoped.refreshTokens
		f.Root.ServerConfig().SetRefreshTokenStore(f.refreshTokens)
	}
	unscoped := newScene(t, setup{unscoped: true, configure: share})
	const scope = "openid plain.read offline_access"

	scoped.storeWide(t, "wide", codeClient, scope, alice())
	requireAccessToken(t, scoped.redeem(t, codeClient, "wide").get("access_token"))
	requireAccessToken(t, unscoped.redeem(t, codeClient, "wide").get("access_token"), unregistered...)
	requireAccessToken(t, scoped.redeem(t, codeClient, "wide").get("access_token"))

	handle := unscoped.codeFlow(t, scope).get("refresh_token")
	requireAccessToken(t, unscoped.redeem(t, codeClient, handle).get("access_token"), unregistered...)
	requireAccessToken(t, scoped.redeem(t, codeClient, handle).get("access_token"))
}

func TestSessionChecksAndRevocationSeeTheSessionOfTheSubject(t *testing.T) {
	t.Parallel()

	for name, unscoped := range map[string]bool{"scoped": false, "unscoped": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sessions := sessionpkg.NewMemoryStore(nil)
			f := newScene(t, setup{bindSessions: true, unscoped: unscoped, configure: func(f *scene) {
				f.Root.ServerConfig().SetSessionStore(sessions)
			}})
			f.Options.ServerSideSessions.Enabled = true
			f.Options.ServerSideSessions.CookieSecure = false
			f.client(serviceClient).AccessTokenType = wicket.AccessTokenTypeReference
			now := time.Now().UTC()
			for _, id := range []string{"s1", "s2", "s3"} {
				require.NoError(t, sessions.CreateSession(t.Context(), &sessionpkg.Record{SessionID: id, SubjectID: "alice", Created: now, Renewed: now, Expires: now.Add(time.Hour)}))
			}
			// tokens returns an issued and a reissued access token of session id.
			tokens := func(id string) []string {
				f.signInGrant(withoutConfirmation(newClaim("sid", id)))
				issued := f.password(t, "openid plain.read offline_access")
				reissued := f.redeem(t, serviceClient, issued.get("refresh_token"))
				return []string{issued.get("access_token"), reissued.get("access_token")}
			}
			check := func(list []string, active bool) {
				t.Helper()
				for _, token := range list {
					got := f.userinfo(t, token)
					require.Equal(t, active, f.introspect(t, "plain", token)["active"])
					if active {
						require.Equal(t, http.StatusOK, got.status, got.body)
						continue
					}
					require.Equal(t, http.StatusUnauthorized, got.status, got.body)
					require.Contains(t, got.body, "invalid_token")
				}
			}
			first, second, third := tokens("s1"), tokens("s2"), tokens("s3")
			check(first, true)
			check(second, true)

			require.NoError(t, sessions.DeleteSession(t.Context(), "s2"))
			check(second, false)
			_, err := sessions.RenewSession(t.Context(), "s3", now, now.Add(-time.Minute))
			require.NoError(t, err)
			check(third, false)
			check(first, true)

			removed, err := f.refreshTokens.RemoveRefreshTokensBySession(t.Context(), "s1")
			require.NoError(t, err)
			require.Equal(t, 1, removed)
			removed, err = f.referenceTokens.RemoveReferenceTokensBySession(t.Context(), "s1")
			require.NoError(t, err)
			require.Equal(t, 2, removed)
			check(first, false)
			removed, err = f.refreshTokens.RemoveRefreshTokensBySession(t.Context(), "s2")
			require.NoError(t, err)
			require.Equal(t, 1, removed, "the records of other sessions are kept")
			removed, err = f.referenceTokens.RemoveReferenceTokensBySession(t.Context(), "s2")
			require.NoError(t, err)
			require.Equal(t, 2, removed, "the records of other sessions are kept")
		})
	}
}
