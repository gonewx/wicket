// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package orphanedgrants covers the revocation of the grants a browser
// session holds once another user signs in on that browser.
package orphanedgrants

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	clientId       = "orphaned.client"
	deviceClientId = "orphaned.device"
	clientSecret   = "secret"
	redirectUri    = "https://client.example/callback"

	alice = "alice"
	bob   = "bob"
)

// failingCodeStore is the in-memory authorization code store whose removal
// by session fails, and which records that it was asked. The authorization
// codes are the first grants revoked.
type failingCodeStore struct {
	*storage_impl.AuthorizationCodeStore
	asked int
}

func (s *failingCodeStore) RemoveAuthorizationCodesBySession(context.Context, string) (int, error) {
	s.asked++
	return 0, errors.New("authorization code store unavailable")
}

// failingDeviceStore is the in-memory device flow store whose removal by
// session fails, and which records that it was asked.
type failingDeviceStore struct {
	*storage_memory.MemoryDeviceFlowStore
	asked int
}

func (s *failingDeviceStore) RemoveDeviceCodesBySession(context.Context, string) (int, error) {
	s.asked++
	return 0, errors.New("device flow store unavailable")
}

type setup struct {
	revoke      bool
	consumption *services.RefreshTokenConsumption
	codes       *failingCodeStore
	devices     *failingDeviceStore
	// reference issues reference access tokens.
	reference bool
	// sessions, when set, is the server-side session store.
	sessions sessionpkg.Store
	// backChannelLogoutUri, when set, is the back-channel logout URI of the
	// authorization code client.
	backChannelLogoutUri string
}

type fixture struct {
	*integration_common.WicketPipeline
	// browsers are two browsers with their own cookie jars.
	browsers [2]*integration_common.BrowserClient
	// cookieProtector unprotects the session cookie while the revocation
	// is declared; nil otherwise.
	cookieProtector dp.DataProtector
}

func newFixture(t *testing.T, s setup) *fixture {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	cfg := pipeline.Root.ServerConfig()
	var cookieProtector dp.DataProtector
	if s.revoke {
		cfg.SetRevokeGrantsOnSessionSubjectChange(true)
		protection := integration_common.NewPushedAuthorizationProtection()
		cfg.SetSessionCookieDataProtectionProvider(protection)
		cookieProtector = protection.Create(di.SessionCookieProtectionPurpose)
	}
	if s.consumption != nil {
		cfg.SetRefreshTokenConsumption(*s.consumption)
	}
	if s.codes != nil {
		cfg.SetAuthorizationCodeStore(s.codes)
	}
	if s.devices != nil {
		cfg.SetDeviceFlowStore(s.devices)
	}
	if s.codes != nil || s.devices != nil {
		cfg.SetHandleStorage(storage.HandleStorageHashed)
	}
	if s.sessions != nil {
		cfg.SetSessionStore(s.sessions)
	}
	if s.backChannelLogoutUri != "" {
		pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	}

	client := storage_models.NewClient()
	client.ClientId = clientId
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256(clientSecret)
	client.ClientSecrets = []*storage_models.Secret{secret}
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesCode); err != nil {
		t.Fatal(err)
	}
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api1"}
	client.AllowOfflineAccess = true
	client.RequirePkce = false
	client.RequireConsent = false
	client.RedirectUris = []string{redirectUri}
	client.BackChannelLogoutUri = s.backChannelLogoutUri
	if s.reference {
		client.AccessTokenType = wicket.AccessTokenTypeReference
	}
	if s.consumption != nil {
		client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
	} else {
		client.RefreshTokenUsage = wicket.TokenUsageReUse
	}
	device := storage_models.NewClient()
	device.ClientId = deviceClientId
	deviceSecret := storage_models.NewSecret()
	deviceSecret.Value = utils.Sha256(clientSecret)
	device.ClientSecrets = []*storage_models.Secret{deviceSecret}
	if err := device.SetAllowedGrantTypes(wicket.GrantTypesDeviceFlow); err != nil {
		t.Fatal(err)
	}
	device.AllowedScopes = []string{wicket.StandardScopesOpenId, "api1"}
	device.AllowOfflineAccess = true
	pipeline.Clients = append(pipeline.Clients, client, device)
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())

	resource := storage_models.NewApiResource()
	resource.Name = "api1"
	resource.Scopes = []string{"api1"}
	apiSecret := storage_models.NewSecret()
	apiSecret.Value = utils.Sha256(clientSecret)
	resource.ApiSecrets = []*storage_models.Secret{apiSecret}
	pipeline.ApiResources = append(pipeline.ApiResources, resource)
	scope := storage_models.NewApiScope()
	scope.Name = "api1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)

	pipeline.Initialize()
	// The browser session lives in a server-side session; the test server
	// speaks plain HTTP, so the session cookie must not be marked Secure.
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	if s.backChannelLogoutUri != "" {
		pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	}
	t.Cleanup(pipeline.TestServer.Close)

	// The second browser gets its own client: a browser client keeps its
	// cookie jar and redirect policy on the client it is given.
	second := *pipeline.TestServer.Client()
	return &fixture{
		WicketPipeline:  pipeline,
		browsers:        [2]*integration_common.BrowserClient{pipeline.BrowserClient, integration_common.NewBrowserClient(&second)},
		cookieProtector: cookieProtector,
	}
}

// use makes browser the one the pipeline drives.
func (f *fixture) use(browser int) {
	f.BrowserClient = f.browsers[browser]
}

func (f *fixture) sessionCookie(t *testing.T, browser int) string {
	t.Helper()
	cookie := f.browsers[browser].GetCookie(f.TestServer.URL, "wicket.session")
	require.NotNil(t, cookie, "browser %d holds a session cookie", browser)
	return cookie.Value
}

// sessionId returns the session id the session cookie of browser names:
// the cookie value without the revocation, its unprotected value with it.
func (f *fixture) sessionId(t *testing.T, browser int) string {
	t.Helper()
	value := f.sessionCookie(t, browser)
	if f.cookieProtector == nil {
		return value
	}
	protected, err := base64.RawURLEncoding.DecodeString(value)
	require.NoError(t, err, "browser %d holds a base64url session cookie", browser)
	sessionId, err := f.cookieProtector.Unprotect(protected)
	require.NoError(t, err, "browser %d holds a protected session cookie", browser)
	require.NotEqual(t, value, string(sessionId), "the session cookie does not carry the session id")
	return string(sessionId)
}

func (f *fixture) login(t *testing.T, browser int, subject string) {
	t.Helper()
	f.use(browser)
	require.NoError(t, f.Login(subject))
}

// code runs the authorize endpoint in browser and returns the code.
func (f *fixture) code(t *testing.T, browser int) string {
	t.Helper()
	f.use(browser)
	authorization := f.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId:     clientId,
		ResponseType: "code",
		Scope:        "openid api1 offline_access",
		RedirectUri:  redirectUri,
		State:        "state",
		Nonce:        "nonce",
	})
	require.NotNil(t, authorization)
	require.NotEmpty(t, authorization.Code())
	return authorization.Code()
}

func (f *fixture) token(t *testing.T, form url.Values) (int, string) {
	t.Helper()
	form.Set("client_id", clientId)
	form.Set("client_secret", clientSecret)
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.TokenEndpoint, form)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode, string(body)
}

// accessToken redeems a fresh code of browser and returns the access token.
func (f *fixture) accessToken(t *testing.T, browser int) string {
	t.Helper()
	status, body := f.token(t, redeemCode(f.code(t, browser)))
	require.Equal(t, http.StatusOK, status, "code exchange: %s", body)
	access := gjson.Get(body, "access_token").String()
	require.NotEmpty(t, access, "code exchange: %s", body)
	return access
}

// active introspects token as the API and reports whether it is active.
func (f *fixture) active(t *testing.T, token string) bool {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+integration_common.IntrospectionEndpoint,
		strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	request.SetBasicAuth("api1", clientSecret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "introspection: %s", body)
	return gjson.GetBytes(body, "active").Bool()
}

func redeemCode(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectUri}}
}

func redeemRefresh(refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
}

// refreshToken redeems a fresh code of browser and returns the refresh token.
func (f *fixture) refreshToken(t *testing.T, browser int) string {
	t.Helper()
	status, body := f.token(t, redeemCode(f.code(t, browser)))
	require.Equal(t, http.StatusOK, status, "code exchange: %s", body)
	refresh := gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, refresh, "code exchange: %s", body)
	return refresh
}

// redeem exchanges refresh and returns the refresh token of the response.
func (f *fixture) redeem(t *testing.T, refresh string) string {
	t.Helper()
	status, body := f.token(t, redeemRefresh(refresh))
	require.Equal(t, http.StatusOK, status, "refresh exchange: %s", body)
	next := gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, next, "refresh exchange: %s", body)
	return next
}

func (f *fixture) requireInvalidGrant(t *testing.T, form url.Values) {
	t.Helper()
	status, body := f.token(t, form)
	require.Equal(t, http.StatusBadRequest, status, "token endpoint: %s", body)
	require.Equal(t, "invalid_grant", gjson.Get(body, "error").String(), "token endpoint: %s", body)
}

// sharedBrowser runs the common scene: alice obtains a refresh token in each
// browser and an unredeemed code in browser 0, then bob signs in on browser
// 0. It returns alice's refresh tokens and her unredeemed code.
func sharedBrowser(t *testing.T, f *fixture) (first, second, pending string) {
	t.Helper()
	f.login(t, 0, alice)
	first = f.refreshToken(t, 0)
	pending = f.code(t, 0)

	f.login(t, 1, alice)
	second = f.refreshToken(t, 1)
	require.NotEqual(t, f.sessionId(t, 0), f.sessionId(t, 1), "each browser has its own session")

	former := f.sessionId(t, 0)
	f.login(t, 0, bob)
	require.NotEqual(t, former, f.sessionId(t, 0), "bob signs in on a new session")
	return first, second, pending
}

func requireBobSignedIn(t *testing.T, f *fixture) {
	t.Helper()
	status, body := f.token(t, redeemCode(f.code(t, 0)))
	require.Equal(t, http.StatusOK, status, "bob's code exchange: %s", body)
	require.NotEmpty(t, gjson.Get(body, "refresh_token").String())
}

func TestAnotherUserSigningInRevokesTheFormerSessionsGrants(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	first, second, pending := sharedBrowser(t, f)

	f.requireInvalidGrant(t, redeemRefresh(first))
	f.redeem(t, second)
	f.requireInvalidGrant(t, redeemCode(pending))
	requireBobSignedIn(t, f)
}

func TestGrantsAreKeptWithoutTheDeclaration(t *testing.T) {
	f := newFixture(t, setup{})
	first, second, pending := sharedBrowser(t, f)

	f.redeem(t, first)
	f.redeem(t, second)
	status, body := f.token(t, redeemCode(pending))
	require.Equal(t, http.StatusOK, status, "the pending code is still redeemable: %s", body)
	requireBobSignedIn(t, f)
}

func TestTheSameUserSigningInAgainKeepsTheGrants(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	refresh := f.refreshToken(t, 0)

	f.login(t, 0, alice)

	f.redeem(t, refresh)
}

func TestARotatedRefreshTokenIsRevokedWithItsSession(t *testing.T) {
	for name, consumption := range map[string]services.RefreshTokenConsumption{
		"removed on redemption": services.RefreshTokenRemovedOnRedemption,
		"marked on redemption":  services.RefreshTokenMarkedOnRedemption,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, setup{revoke: true, consumption: &consumption})
			f.login(t, 0, alice)
			refresh := f.refreshToken(t, 0)
			rotated := f.redeem(t, refresh)
			require.NotEqual(t, refresh, rotated)

			f.login(t, 0, bob)

			f.requireInvalidGrant(t, redeemRefresh(rotated))
			requireBobSignedIn(t, f)
		})
	}
}

func TestAFailingStoreDoesNotStopTheRevocationOrTheSignIn(t *testing.T) {
	codes := &failingCodeStore{AuthorizationCodeStore: storage_impl.NewAuthorizationCodeStore()}
	f := newFixture(t, setup{revoke: true, codes: codes})
	first, second, pending := sharedBrowser(t, f)

	require.Equal(t, 1, codes.asked)
	// The refresh tokens are revoked after the failed removal of the codes.
	f.requireInvalidGrant(t, redeemRefresh(first))
	f.redeem(t, second)
	// The failing store removed nothing, so alice's pending code survives.
	status, body := f.token(t, redeemCode(pending))
	require.Equal(t, http.StatusOK, status, "the pending code was not removed: %s", body)
	requireBobSignedIn(t, f)
}

func TestReferenceTokensOfTheFormerSessionAreRevoked(t *testing.T) {
	f := newFixture(t, setup{revoke: true, reference: true})
	f.login(t, 0, alice)
	first := f.accessToken(t, 0)
	f.login(t, 1, alice)
	second := f.accessToken(t, 1)
	require.True(t, f.active(t, first))
	require.True(t, f.active(t, second))

	f.login(t, 0, bob)

	require.False(t, f.active(t, first), "alice's reference token of the shared browser")
	require.True(t, f.active(t, second), "alice's reference token of her other browser")
}

func TestPersistedGrantsOfTheFormerSessionAreRevoked(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	f.login(t, 1, alice)
	grants := godi.GetRequired[storage.PersistedGrantStore](f.Root)
	ctx := context.Background()
	now := godi.GetRequired[services.SystemClock](f.Root).Now()
	for key, session := range map[string]string{"shared": f.sessionId(t, 0), "other": f.sessionId(t, 1)} {
		require.NoError(t, grants.Store(ctx, &storage_models.PersistedGrant{
			Key: key, Type: "test", SubjectId: alice, ClientId: clientId, SessionId: session, CreationTime: now,
		}))
	}

	f.login(t, 0, bob)

	_, err := grants.Get(ctx, "shared")
	require.ErrorIs(t, err, storage.ErrNotFound, "the grant of the shared browser's session is removed")
	_, err = grants.Get(ctx, "other")
	require.NoError(t, err, "the grant of alice's other session is kept")
}

// sessionRecord reads the server-side session record of sessionId.
func (f *fixture) sessionRecord(t *testing.T, sessionId string) *sessionpkg.Record {
	t.Helper()
	record, err := godi.GetRequired[sessionpkg.Store](f.Root).GetSession(context.Background(), sessionId)
	require.NoError(t, err)
	return record
}

// expireSession makes the server-side session record of sessionId expire.
func (f *fixture) expireSession(t *testing.T, sessionId string) {
	t.Helper()
	record := f.sessionRecord(t, sessionId)
	record.Expires = godi.GetRequired[services.SystemClock](f.Root).Now().Add(-time.Second)
	require.NoError(t, godi.GetRequired[sessionpkg.Store](f.Root).UpdateSession(context.Background(), record))
}

func (f *fixture) sessionLifetime() time.Duration {
	if lifetime := f.Options.ServerSideSessions.SessionLifetime; lifetime > 0 {
		return lifetime
	}
	return 14 * 24 * time.Hour
}

func TestAnotherUserSigningInAfterTheSameUserSignedInAgainRevokesTheFirstGrants(t *testing.T) {
	for name, tc := range map[string]struct {
		revoke  bool
		revoked bool
	}{
		"with the declaration":    {revoke: true, revoked: true},
		"without the declaration": {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, setup{revoke: tc.revoke})
			f.login(t, 0, alice)
			first := f.refreshToken(t, 0)
			f.login(t, 0, alice)

			f.login(t, 0, bob)

			if tc.revoked {
				f.requireInvalidGrant(t, redeemRefresh(first))
			} else {
				f.redeem(t, first)
			}
			requireBobSignedIn(t, f)
		})
	}
}

func TestTheSameUserSigningInAgainKeepsAndRenewsTheSession(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)
	// The record is made to expire soon, so that its renewal shows.
	record := f.sessionRecord(t, former)
	clock := godi.GetRequired[services.SystemClock](f.Root)
	record.Expires = clock.Now().Add(time.Minute)
	require.NoError(t, godi.GetRequired[sessionpkg.Store](f.Root).UpdateSession(context.Background(), record))
	signedIn := clock.Now()

	f.login(t, 0, alice)

	require.Equal(t, former, f.sessionId(t, 0), "the session cookie keeps naming the session")
	renewed := f.sessionRecord(t, former)
	require.False(t, renewed.Expires.Before(signedIn.Add(f.sessionLifetime())), "the session expires one lifetime after the sign-in")
	require.Equal(t, record.Created, renewed.Created)
}

func TestAnotherUserSigningInStartsANewSession(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)

	f.login(t, 0, bob)

	require.NotEqual(t, former, f.sessionId(t, 0), "the sign-in starts a new session")
	require.Equal(t, bob, f.sessionRecord(t, f.sessionId(t, 0)).SubjectID)
}

func TestTheSameUserSigningInOnAnExpiredSessionContinuesIt(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)
	first := f.refreshToken(t, 0)
	f.expireSession(t, former)
	expired := f.sessionRecord(t, former)
	signedIn := godi.GetRequired[services.SystemClock](f.Root).Now()

	f.login(t, 0, alice)

	require.Equal(t, former, f.sessionId(t, 0), "the session cookie keeps naming the session")
	renewed := f.sessionRecord(t, former)
	require.Equal(t, alice, renewed.SubjectID)
	require.Equal(t, expired.Created, renewed.Created)
	require.True(t, renewed.Expires.After(expired.Expires), "the session expiry moves forward")
	require.False(t, renewed.Expires.Before(signedIn.Add(f.sessionLifetime())), "the session expires one lifetime after the sign-in")

	f.login(t, 0, bob)

	require.NotEqual(t, former, f.sessionId(t, 0), "bob signs in on a new session")
	f.requireInvalidGrant(t, redeemRefresh(first))
	requireBobSignedIn(t, f)
}

func TestAnotherUserSigningInOnAnExpiredSessionRevokesItsGrants(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)
	first := f.refreshToken(t, 0)
	f.expireSession(t, former)

	f.login(t, 0, bob)

	require.NotEqual(t, former, f.sessionId(t, 0), "bob signs in on a new session")
	f.requireInvalidGrant(t, redeemRefresh(first))
	requireBobSignedIn(t, f)
}

// signedIn redeems a fresh code of browser and returns the refresh token
// and the sid of the identity token.
func (f *fixture) signedIn(t *testing.T, browser int) (refresh, sid string) {
	t.Helper()
	status, body := f.token(t, redeemCode(f.code(t, browser)))
	require.Equal(t, http.StatusOK, status, "code exchange: %s", body)
	refresh = gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, refresh, "code exchange: %s", body)
	segments := strings.Split(gjson.Get(body, "id_token").String(), ".")
	require.Len(t, segments, 3, "code exchange: %s", body)
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)
	var claims struct {
		Sid string `json:"sid"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.NotEmpty(t, claims.Sid, "the identity token carries sid")
	return refresh, claims.Sid
}

func TestASessionCookieSetToAnotherUsersSidDoesNotRevokeTheirGrants(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	refresh, sid := f.signedIn(t, 0)
	require.Equal(t, sid, f.sessionId(t, 0))

	// bob sets the session cookie of his own browser to alice's sid, which
	// he learnt as a relying party would, and signs in.
	server, err := url.Parse(f.TestServer.URL)
	require.NoError(t, err)
	f.browsers[1].Jar.SetCookies(server, []*http.Cookie{{Name: "wicket.session", Value: sid, Path: "/"}})
	f.login(t, 1, bob)

	f.redeem(t, refresh)
	require.NotEqual(t, sid, f.sessionId(t, 1), "bob signs in on a new session")
	require.Equal(t, bob, f.sessionRecord(t, f.sessionId(t, 1)).SubjectID)
	require.Equal(t, alice, f.sessionRecord(t, sid).SubjectID, "alice's session is kept")
}

// deviceCodes asks the device authorization endpoint for codes of the device
// client and returns its device code and user code.
func (f *fixture) deviceCodes(t *testing.T) (deviceCode, userCode string) {
	t.Helper()
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.DeviceAuthorization, url.Values{
		"client_id":     {deviceClientId},
		"client_secret": {clientSecret},
		"scope":         {"openid api1 offline_access"},
	})
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "device authorization: %s", body)
	deviceCode = gjson.GetBytes(body, "device_code").String()
	userCode = gjson.GetBytes(body, "user_code").String()
	require.NotEmpty(t, deviceCode, "device authorization: %s", body)
	require.NotEmpty(t, userCode, "device authorization: %s", body)
	return deviceCode, userCode
}

// approveDevice approves userCode for subject within sessionId, as the
// host's verification page does.
func (f *fixture) approveDevice(t *testing.T, userCode, subject, sessionId string) {
	t.Helper()
	principal, err := models.NewLocalUser(models.WithLocalUserSubjectId(subject)).CreatePrincipal()
	require.NoError(t, err)
	scope := f.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	interaction := godi.GetRequired[services.DeviceFlowInteractionService](scope)
	require.NoError(t, interaction.Approve(context.Background(), userCode, principal, sessionId, []string{wicket.StandardScopesOpenId, "api1", "offline_access"}))
}

// pollDevice redeems deviceCode at the token endpoint as the device client.
func (f *fixture) pollDevice(t *testing.T, deviceCode string) (int, string) {
	t.Helper()
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.TokenEndpoint, url.Values{
		"grant_type":    {wicket.GrantTypeDeviceCode},
		"client_id":     {deviceClientId},
		"client_secret": {clientSecret},
		"device_code":   {deviceCode},
	})
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode, string(body)
}

// requireApprovedWithin checks, without polling, that the device flow of
// userCode is approved within sessionId: a poll would redeem and remove it.
func (f *fixture) requireApprovedWithin(t *testing.T, userCode, sessionId string) {
	t.Helper()
	record, err := godi.GetRequired[storage.DeviceFlowStore](f.Root).FindByUserCode(context.Background(), userCode)
	require.NoError(t, err)
	require.True(t, record.IsAuthorized, "the device flow is approved")
	require.Equal(t, sessionId, record.SessionId, "the approval carries the session")
}

func TestApprovedDeviceCodesOfTheFormerSessionAreRevoked(t *testing.T) {
	f := newFixture(t, setup{revoke: true})
	f.login(t, 0, alice)
	shared := f.sessionId(t, 0)
	f.login(t, 1, alice)
	other := f.sessionId(t, 1)
	pending, pendingUser := f.deviceCodes(t)
	kept, keptUser := f.deviceCodes(t)
	f.approveDevice(t, pendingUser, alice, shared)
	f.approveDevice(t, keptUser, alice, other)
	f.requireApprovedWithin(t, pendingUser, shared)
	f.requireApprovedWithin(t, keptUser, other)

	f.login(t, 0, bob)

	// The device code approved within the shared browser's session is gone:
	// the token endpoint no longer finds it, rather than reporting it pending.
	status, body := f.pollDevice(t, pending)
	require.Equal(t, http.StatusBadRequest, status, "token endpoint: %s", body)
	require.Equal(t, "invalid_grant", gjson.Get(body, "error").String(), "token endpoint: %s", body)
	require.Empty(t, gjson.Get(body, "access_token").String(), "token endpoint: %s", body)
	// The one approved within alice's other session is still redeemable.
	status, body = f.pollDevice(t, kept)
	require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
	require.NotEmpty(t, gjson.Get(body, "access_token").String(), "token endpoint: %s", body)
	requireBobSignedIn(t, f)
}

func TestAFailingDeviceStoreDoesNotStopTheRevocationOrTheSignIn(t *testing.T) {
	devices := &failingDeviceStore{MemoryDeviceFlowStore: storage_memory.NewMemoryDeviceFlowStore()}
	f := newFixture(t, setup{revoke: true, devices: devices})
	f.login(t, 0, alice)
	shared := f.sessionId(t, 0)
	refresh := f.refreshToken(t, 0)
	pending, pendingUser := f.deviceCodes(t)
	f.approveDevice(t, pendingUser, alice, shared)
	f.requireApprovedWithin(t, pendingUser, shared)

	f.login(t, 0, bob)

	require.Equal(t, 1, devices.asked)
	requireBobSignedIn(t, f)
	// The refresh tokens are revoked after the failed removal of the device
	// codes.
	f.requireInvalidGrant(t, redeemRefresh(refresh))
	// The failing store removed nothing, so alice's device code survives.
	status, body := f.pollDevice(t, pending)
	require.Equal(t, http.StatusOK, status, "the device code was not removed: %s", body)
}

// agingSessionStore makes the session records it holds older as the test
// advances its clock, as agingStore of the refresh rotation tests does for
// refresh tokens: the pipeline gives the user session the system clock and
// offers no seam to replace it. Every time a record is written with is moved
// forward by the elapsed simulated time, so the store holds simulated times,
// and moved backward by the then elapsed time when read: the core, judging
// with the system clock, sees each record as old as the adjustable clock
// says, renewals included.
type agingSessionStore struct {
	*sessionpkg.MemoryStore
	clock *integration_common.AdjustableClock
	start time.Time
}

func newAgingSessionStore(clock *integration_common.AdjustableClock) *agingSessionStore {
	return &agingSessionStore{MemoryStore: sessionpkg.NewMemoryStore(clock), clock: clock, start: clock.Now()}
}

func (s *agingSessionStore) age() time.Duration { return s.clock.Now().Sub(s.start) }

// shiftedRecord returns a copy of rec whose times are moved by d; a zero
// time stays zero.
func shiftedRecord(rec *sessionpkg.Record, d time.Duration) *sessionpkg.Record {
	if rec == nil {
		return nil
	}
	shifted := *rec
	shifted.ClientIDs = append([]string(nil), rec.ClientIDs...)
	for _, at := range []*time.Time{&shifted.Created, &shifted.Renewed, &shifted.Expires} {
		if !at.IsZero() {
			*at = at.Add(d)
		}
	}
	return &shifted
}

func (s *agingSessionStore) CreateSession(ctx context.Context, rec *sessionpkg.Record) error {
	return s.MemoryStore.CreateSession(ctx, shiftedRecord(rec, s.age()))
}

func (s *agingSessionStore) UpdateSession(ctx context.Context, rec *sessionpkg.Record) error {
	return s.MemoryStore.UpdateSession(ctx, shiftedRecord(rec, s.age()))
}

// RenewSession stores the renewal times moved forward by the elapsed
// simulated time and returns the renewed record moved back by it, as the
// other methods do: the embedded store would otherwise write the times
// unshifted.
func (s *agingSessionStore) RenewSession(ctx context.Context, sessionID string, renewed, expires time.Time) (*sessionpkg.Record, error) {
	age := s.age()
	shift := func(at time.Time) time.Time {
		if at.IsZero() {
			return at
		}
		return at.Add(age)
	}
	rec, err := s.MemoryStore.RenewSession(ctx, sessionID, shift(renewed), shift(expires))
	if err != nil {
		return rec, err
	}
	return shiftedRecord(rec, -age), nil
}

// TouchSession stores the touch time moved forward by the elapsed simulated
// time, as RenewSession does; a zero time stays zero.
func (s *agingSessionStore) TouchSession(ctx context.Context, sessionID string, renewed time.Time) error {
	if !renewed.IsZero() {
		renewed = renewed.Add(s.age())
	}
	return s.MemoryStore.TouchSession(ctx, sessionID, renewed)
}

func (s *agingSessionStore) GetSession(ctx context.Context, sessionID string) (*sessionpkg.Record, error) {
	rec, err := s.MemoryStore.GetSession(ctx, sessionID)
	if err != nil {
		return rec, err
	}
	return shiftedRecord(rec, -s.age()), nil
}

func (s *agingSessionStore) GetSessionsBySubjectID(ctx context.Context, subjectID string) ([]*sessionpkg.Record, error) {
	recs, err := s.MemoryStore.GetSessionsBySubjectID(ctx, subjectID)
	if err != nil {
		return recs, err
	}
	shifted := make([]*sessionpkg.Record, 0, len(recs))
	for _, rec := range recs {
		shifted = append(shifted, shiftedRecord(rec, -s.age()))
	}
	return shifted, nil
}

// agingCookieTransport lets a browser drop its session cookie once the
// cookie is older than its Max-Age by the adjustable clock, as a browser
// does by the wall clock. It records the Max-Age of the last session cookie
// the server set and when, by the simulated time; before each request it
// removes an outlived session cookie from the jar and from the request.
type agingCookieTransport struct {
	base    http.RoundTripper
	browser *integration_common.BrowserClient
	server  string
	clock   *integration_common.AdjustableClock
	start   time.Time

	mu     sync.Mutex
	set    bool
	at     time.Duration
	maxAge int
}

func (f *fixture) ageSessionCookie(browser int, clock *integration_common.AdjustableClock) *agingCookieTransport {
	client := f.browsers[browser]
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	transport := &agingCookieTransport{base: base, browser: client, server: f.TestServer.URL, clock: clock, start: clock.Now()}
	client.SetTransport(transport)
	return transport
}

// lastMaxAge is the Max-Age of the session cookie the server set last.
func (a *agingCookieTransport) lastMaxAge(t *testing.T) time.Duration {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	require.True(t, a.set, "the server set a session cookie")
	return time.Duration(a.maxAge) * time.Second
}

// lastSetAt is the simulated time, since the transport started, at which
// the server set the session cookie last.
func (a *agingCookieTransport) lastSetAt(t *testing.T) time.Duration {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	require.True(t, a.set, "the server set a session cookie")
	return a.at
}

func (a *agingCookieTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	a.mu.Lock()
	age := a.clock.Now().Sub(a.start)
	if a.set && age-a.at > time.Duration(a.maxAge)*time.Second {
		a.set = false
		a.browser.RemoveCookie(a.server, "wicket.session")
	}
	if !a.set {
		// The client added the jar's cookies before the transport runs.
		kept := request.Clone(request.Context())
		kept.Header.Del("Cookie")
		for _, cookie := range request.Cookies() {
			if cookie.Name != "wicket.session" {
				kept.AddCookie(cookie)
			}
		}
		request = kept
	}
	a.mu.Unlock()

	response, err := a.base.RoundTrip(request)
	if err != nil {
		return response, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, cookie := range response.Cookies() {
		if cookie.Name != "wicket.session" {
			continue
		}
		a.set = cookie.MaxAge > 0
		a.at = age
		a.maxAge = cookie.MaxAge
	}
	return response, nil
}

// userinfo calls the userinfo endpoint with accessToken and returns the
// status code.
func (f *fixture) userinfo(t *testing.T, accessToken string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, f.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return response.StatusCode
}

// retention is the expired session retention in effect while the
// revocation is on.
func (f *fixture) retention() time.Duration {
	if retention := f.Options.ServerSideSessions.ExpiredSessionRetention; retention > 0 {
		return retention
	}
	return f.sessionLifetime()
}

// expiredSessionScene signs alice in on browser 0 under simulated time and
// returns her refresh token and access token, with the session id. The
// session cookie lives for the session lifetime and the retention.
func expiredSessionScene(t *testing.T) (f *fixture, clock *integration_common.AdjustableClock, cookies *agingCookieTransport, former, refresh, access string) {
	t.Helper()
	clock = integration_common.NewAdjustableClock(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC))
	f = newFixture(t, setup{revoke: true, sessions: newAgingSessionStore(clock)})
	cookies = f.ageSessionCookie(0, clock)
	f.login(t, 0, alice)
	former = f.sessionId(t, 0)
	require.Equal(t, f.sessionLifetime()+f.retention(), cookies.lastMaxAge(t), "the session cookie outlives the session by the retention")
	require.Equal(t, 2*f.sessionLifetime(), cookies.lastMaxAge(t), "the retention defaults to the session lifetime")
	refresh = f.refreshToken(t, 0)
	access = f.accessToken(t, 0)
	return f, clock, cookies, former, refresh, access
}

// advanceWithinRetention moves the simulated time past the expiry of the
// session former but not past the Max-Age of its cookie.
func advanceWithinRetention(t *testing.T, f *fixture, clock *integration_common.AdjustableClock, cookies *agingCookieTransport, former string) {
	t.Helper()
	lifetime := f.sessionLifetime()
	clock.Advance(lifetime + (cookies.lastMaxAge(t)-lifetime)/2)
	require.True(t, f.sessionRecord(t, former).IsExpired(time.Now()), "the session has expired")
}

// expireWithinRetention moves the simulated time past the expiry of the
// session but not past the Max-Age of its cookie, and validates the
// session once through userinfo with a sid-bearing access token.
func expireWithinRetention(t *testing.T, f *fixture, clock *integration_common.AdjustableClock, cookies *agingCookieTransport, former, access string) {
	t.Helper()
	require.Equal(t, http.StatusOK, f.userinfo(t, access), "userinfo accepts the live session")
	advanceWithinRetention(t, f, clock, cookies, former)

	require.Equal(t, http.StatusUnauthorized, f.userinfo(t, access), "userinfo rejects the expired session")
	record := f.sessionRecord(t, former)
	require.Equal(t, alice, record.SubjectID, "the expired session record is kept after validation")
}

func TestTheSameUserSigningInWithinTheRetentionContinuesTheSession(t *testing.T) {
	f, clock, cookies, former, refresh, access := expiredSessionScene(t)
	expireWithinRetention(t, f, clock, cookies, former, access)

	f.login(t, 0, alice)

	require.Equal(t, former, f.sessionId(t, 0), "the sign-in continues the expired session")
	require.False(t, f.sessionRecord(t, former).IsExpired(time.Now()), "the session is renewed")
	f.redeem(t, refresh)
}

func TestAnotherUserSigningInWithinTheRetentionRevokesTheGrants(t *testing.T) {
	f, clock, cookies, former, refresh, access := expiredSessionScene(t)
	expireWithinRetention(t, f, clock, cookies, former, access)

	f.login(t, 0, bob)

	f.requireInvalidGrant(t, redeemRefresh(refresh))
	require.NotEqual(t, former, f.sessionId(t, 0), "bob signs in on a new session")
	require.Equal(t, bob, f.sessionRecord(t, f.sessionId(t, 0)).SubjectID)
	requireBobSignedIn(t, f)
}

func TestSigningInAfterTheRetentionStartsANewSession(t *testing.T) {
	f, clock, cookies, former, _, _ := expiredSessionScene(t)
	clock.Advance(cookies.lastMaxAge(t) + time.Minute)

	f.login(t, 0, alice)

	require.NotEqual(t, former, f.sessionId(t, 0), "the browser dropped the cookie, so the sign-in starts a new session")
}

func TestTheSessionCookieLivesForTheSessionLifetimeWithoutTheDeclaration(t *testing.T) {
	clock := integration_common.NewAdjustableClock(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC))
	f := newFixture(t, setup{})
	f.Options.ServerSideSessions.ExpiredSessionRetention = time.Hour
	cookies := f.ageSessionCookie(0, clock)

	f.login(t, 0, alice)

	require.Equal(t, f.sessionLifetime(), cookies.lastMaxAge(t))
}

// tokenClaims returns the claims of the JWT token, unverified.
func tokenClaims(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "a JWT")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return string(payload)
}

// codeTokens redeems a fresh code of browser and returns the token response.
func (f *fixture) codeTokens(t *testing.T, browser int) string {
	t.Helper()
	status, body := f.token(t, redeemCode(f.code(t, browser)))
	require.Equal(t, http.StatusOK, status, "code exchange: %s", body)
	return body
}

// An authenticated request of alice within the retention renews and adopts
// her expired session, so authorization binds the grants it issues to it.
func TestAuthorizingWithinTheRetentionBindsTheGrantsToTheSession(t *testing.T) {
	clock := integration_common.NewAdjustableClock(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC))
	f := newFixture(t, setup{revoke: true, sessions: newAgingSessionStore(clock)})
	cookies := f.ageSessionCookie(0, clock)
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)
	require.Empty(t, f.sessionRecord(t, former).ClientIDs, "no client has authorized within the session yet")
	advanceWithinRetention(t, f, clock, cookies, former)
	advanced := clock.Now().Sub(cookies.start)
	require.Less(t, cookies.lastSetAt(t), advanced, "the session cookie was set before the clock moved")

	body := f.codeTokens(t, 0)

	access := gjson.Get(body, "access_token").String()
	require.Equal(t, former, gjson.Get(tokenClaims(t, access), "sid").String(), "the access token is bound to the session")
	require.Equal(t, http.StatusOK, f.userinfo(t, access), "userinfo accepts the renewed session")
	record := f.sessionRecord(t, former)
	require.False(t, record.IsExpired(time.Now()), "the session is renewed")
	require.Contains(t, record.ClientIDs, clientId, "the client is recorded for the session")
	require.Equal(t, former, f.sessionId(t, 0), "the browser still names the session")
	require.Equal(t, advanced, cookies.lastSetAt(t), "the session cookie is written again after the clock moved")
	require.Equal(t, f.sessionLifetime()+f.retention(), cookies.lastMaxAge(t), "the rewritten session cookie outlives the session by the retention")
}

func TestAnotherUserSigningInRevokesTheGrantsObtainedWithinTheRetention(t *testing.T) {
	f, clock, cookies, former, _, access := expiredSessionScene(t)
	expireWithinRetention(t, f, clock, cookies, former, access)
	refresh := f.refreshToken(t, 0)

	f.login(t, 0, bob)

	f.requireInvalidGrant(t, redeemRefresh(refresh))
	require.NotEqual(t, former, f.sessionId(t, 0), "bob signs in on a new session")
	requireBobSignedIn(t, f)
}

// logoutReceiver records the logout tokens posted to it.
type logoutReceiver struct {
	server *httptest.Server
	mu     sync.Mutex
	tokens []string
}

func newLogoutReceiver(t *testing.T) *logoutReceiver {
	t.Helper()
	receiver := &logoutReceiver{}
	receiver.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err == nil {
			receiver.mu.Lock()
			receiver.tokens = append(receiver.tokens, r.PostForm.Get("logout_token"))
			receiver.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.server.Close)
	return receiver
}

func (r *logoutReceiver) uri() string { return r.server.URL + "/backchannel-logout" }

func (r *logoutReceiver) received() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tokens...)
}

// signOut sends the end-session request of browser with idToken as hint,
// lets the host logout page sign the user out and loads the callback iframe
// that page renders.
func (f *fixture) signOut(t *testing.T, browser int, idToken string) {
	t.Helper()
	f.use(browser)
	f.LogoutWasCalled = false
	f.LogoutRequest = nil
	response, err := f.BrowserClient.Get(f.TestServer.URL + integration_common.EndSessionEndpoint + "?id_token_hint=" + url.QueryEscape(idToken))
	require.NoError(t, err)
	_ = response.Body.Close()
	require.True(t, f.LogoutWasCalled)
	require.NotNil(t, f.LogoutRequest)
	frame := f.LogoutRequest.SignOutIFrameUrl
	require.NotEmpty(t, frame, "the logout page renders the callback iframe")

	response, err = f.BrowserClient.Get(frame)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
}

// Signing alice out within the retention renews and adopts her expired
// session, so the relying parties recorded for it are told its sid.
func TestSigningOutWithinTheRetentionNotifiesTheRelyingParty(t *testing.T) {
	receiver := newLogoutReceiver(t)
	clock := integration_common.NewAdjustableClock(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC))
	f := newFixture(t, setup{revoke: true, sessions: newAgingSessionStore(clock), backChannelLogoutUri: receiver.uri()})
	cookies := f.ageSessionCookie(0, clock)
	f.login(t, 0, alice)
	former := f.sessionId(t, 0)
	idToken := gjson.Get(f.codeTokens(t, 0), "id_token").String()
	require.NotEmpty(t, idToken)
	require.Equal(t, former, gjson.Get(tokenClaims(t, idToken), "sid").String())
	advanceWithinRetention(t, f, clock, cookies, former)

	f.signOut(t, 0, idToken)

	// The delivery may still run at the wait bound under load.
	require.Eventually(t, func() bool { return len(receiver.received()) > 0 }, 5*time.Second, 20*time.Millisecond, "the relying party receives a logout token")
	tokens := receiver.received()
	require.Len(t, tokens, 1, "the relying party receives one logout token")
	require.Equal(t, former, gjson.Get(tokenClaims(t, tokens[0]), "sid").String(), "the logout token names the session")
	require.Equal(t, former, f.LogoutRequest.SessionId, "the validated request carries the session")
}
