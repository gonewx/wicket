// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"context"
	"net/http"
	urlpkg "net/url"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// newOnlineRevokingSessionPipeline is newSessionPipeline with the online
// refresh tokens of a browser session revoked at logout. Nothing else is
// declared: the revocation needs no session cookie data protection.
func newOnlineRevokingSessionPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Root.ServerConfig().SetRevokeOnlineRefreshTokensOnLogout(true)
	pipeline.Clients = clients
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	pipeline.Start(t)

	pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	return pipeline
}

// sessionRefreshTokens are the refresh tokens seedRefreshTokens stores: the
// online ones of the session are revoked at its logout, the others kept.
var (
	revokedAtLogout = []string{"online", "online-extended"}
	keptAtLogout    = []string{"offline", "other-session", "no-session"}
)

// seedRefreshTokens stores, through the container's refresh token store,
// refresh tokens of the session sessionId (online, online with a scope that
// only contains the text offline_access, offline), an online one of another
// session and an online one recorded without a session.
func seedRefreshTokens(t *testing.T, pipeline *integration_common.WicketPipeline, sessionId string) {
	t.Helper()
	store := godi.GetRequired[storage.RefreshTokenStore](pipeline.Root)
	at := now(pipeline)
	for _, seed := range []struct {
		handle, sessionId string
		scopes            []string
	}{
		{"online", sessionId, []string{"openid"}},
		{"online-extended", sessionId, []string{"openid", "offline_access_extended"}},
		{"offline", sessionId, []string{"openid", wicket.StandardScopesOfflineAccess}},
		{"other-session", "another-session", []string{"openid"}},
		{"no-session", "", []string{"openid"}},
	} {
		token := storage_models.NewRefreshToken()
		token.ClientId = "rp1"
		token.SessionId = seed.sessionId
		token.AuthorizedScopes = seed.scopes
		token.CreationTime = at
		token.Lifetime = 3600
		require.NoError(t, store.StoreRefreshToken(context.Background(), seed.handle, token))
	}
}

// requireRefreshTokens asserts which seeded refresh tokens remain.
func requireRefreshTokens(t *testing.T, pipeline *integration_common.WicketPipeline, removed, kept []string) {
	t.Helper()
	store := godi.GetRequired[storage.RefreshTokenStore](pipeline.Root)
	for _, handle := range removed {
		_, err := store.GetRefreshToken(context.Background(), handle)
		require.ErrorIs(t, err, storage.ErrNotFound, "refresh token %s should have been revoked", handle)
	}
	for _, handle := range kept {
		_, err := store.GetRefreshToken(context.Background(), handle)
		require.NoError(t, err, "refresh token %s should have been kept", handle)
	}
}

// signInAndOut signs bob in to rp1, seeds the refresh tokens of the session
// the identity token names, signs out and loads the callback iframe.
func signInAndOut(t *testing.T, pipeline *integration_common.WicketPipeline) {
	t.Helper()
	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	sid, ok := idClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	seedRefreshTokens(t, pipeline, sid)

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)
}

func TestLogoutRevokesTheOnlineRefreshTokensOfTheSession(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", rp))

	signInAndOut(t, pipeline)

	requireRefreshTokens(t, pipeline, revokedAtLogout, keptAtLogout)
	require.Len(t, rp.received(), 1, "back-channel logout is still delivered")
}

func TestLogoutKeepsRefreshTokensWhileTheRevocationIsOff(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))

	signInAndOut(t, pipeline)

	requireRefreshTokens(t, pipeline, nil, append(append([]string{}, revokedAtLogout...), keptAtLogout...))
	require.Len(t, rp.received(), 1)
}

func TestForgedLogoutContextRevokesNoRefreshToken(t *testing.T) {
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", nil))
	seedRefreshTokens(t, pipeline, "forged-session")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "forged-session", "rp1"))

	requireRefreshTokens(t, pipeline, nil, append(append([]string{}, revokedAtLogout...), keptAtLogout...))
}

func TestLogoutContextOfAnotherSubjectRevokesNoRefreshToken(t *testing.T) {
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", nil))
	seedSession(t, pipeline, "session-1", "bob", "rp1")
	seedRefreshTokens(t, pipeline, "session-1")

	store := pipeline.Root.NewMessageStore_contexts_LogoutNotificationContext()
	handle, err := store.Write(context.Background(), messages.NewMessageWithCreated(&contexts.LogoutNotificationContext{
		SubjectId: "mallory",
		SessionId: "session-1",
		ClientIds: []string{"rp1"},
	}, now(pipeline).Unix()))
	require.NoError(t, err)
	loadCallback(t, pipeline, pipeline.TestServer.URL+integration_common.EndSessionCallbackEndpoint+"?endSessionId="+urlpkg.QueryEscape(handle))

	requireRefreshTokens(t, pipeline, nil, append(append([]string{}, revokedAtLogout...), keptAtLogout...))
}

func TestStaleLogoutContextRevokesNoRefreshToken(t *testing.T) {
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", nil))
	seedSession(t, pipeline, "session-1", "bob", "rp1")
	seedRefreshTokens(t, pipeline, "session-1")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline).Add(-301*time.Second), "session-1", "rp1"))

	requireRefreshTokens(t, pipeline, nil, append(append([]string{}, revokedAtLogout...), keptAtLogout...))
}

func TestFreshLogoutContextOfASeededSessionRevokesItsOnlineRefreshTokens(t *testing.T) {
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", nil))
	seedSession(t, pipeline, "session-1", "bob", "rp1")
	seedRefreshTokens(t, pipeline, "session-1")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "rp1"))

	requireRefreshTokens(t, pipeline, revokedAtLogout, keptAtLogout)
}

// createRefreshToken creates a refresh token for rp1 through the container's
// refresh token service, as a host's own service would, with an access token
// issued in the session sid, and returns its handle.
func createRefreshToken(t *testing.T, pipeline *integration_common.WicketPipeline, sid string, scopes ...string) string {
	t.Helper()
	client := storage_models.NewClient()
	client.ClientId = "rp1"
	handle, err := godi.GetRequired[services.RefreshTokenService](pipeline.Root).CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{
		Client:           client,
		AuthorizedScopes: scopes,
		AccessToken: &storage_models.Token{Claims: []*claims.Claim{
			claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSessionId), claims.WithClaimValue(sid)),
		}},
	})
	require.NoError(t, err)
	return handle
}

func TestRefreshTokensCreatedInTheSessionAreBoundAndRevokedAtLogout(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newOnlineRevokingSessionPipeline(t, relyingPartyClient("rp1", rp))
	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	sid, ok := idClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")

	online := createRefreshToken(t, pipeline, sid, "openid")
	offline := createRefreshToken(t, pipeline, sid, "openid", wicket.StandardScopesOfflineAccess)
	store := godi.GetRequired[storage.RefreshTokenStore](pipeline.Root)
	token, err := store.GetRefreshToken(context.Background(), online)
	require.NoError(t, err)
	require.Equal(t, sid, token.SessionId, "the online refresh token records its session")
	token, err = store.GetRefreshToken(context.Background(), offline)
	require.NoError(t, err)
	require.Empty(t, token.SessionId, "the offline refresh token records no session")

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)

	_, err = store.GetRefreshToken(context.Background(), online)
	require.ErrorIs(t, err, storage.ErrNotFound, "the online refresh token is revoked at logout")
	_, err = store.GetRefreshToken(context.Background(), offline)
	require.NoError(t, err, "the offline refresh token is kept")
}
