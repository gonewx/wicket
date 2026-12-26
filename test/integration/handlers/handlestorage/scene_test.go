// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package handlestorage covers what the choice of the handle storage means at
// the endpoints: a stored key is not a credential, servers of different
// choices and records under either key work together, and a migration of the
// keys may run beside them.
package handlestorage

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	services_memory "github.com/gonewx/wicket/services/memory"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	clientId    = "handles"
	apiName     = "api1"
	secret      = "secret"
	redirectUri = "https://client.example/callback"
	issuer      = "https://issuer.example"
	alice       = "alice"
)

var modes = map[string]storage.HandleStorage{
	"hashed":      storage.HandleStorageHashed,
	"raw":         storage.HandleStorageRaw,
	"hashed only": storage.HandleStorageHashedOnly,
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// recordingCache is a distributed cache that keeps what it was called with.
type recordingCache struct {
	services.DistributedCache
	mu    sync.Mutex
	calls []string
}

func (c *recordingCache) called(parts ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, parts...)
}

func (c *recordingCache) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.calls, "\n")
}

func (c *recordingCache) Get(key string) ([]byte, error) {
	c.called(key)
	return c.DistributedCache.Get(key)
}

func (c *recordingCache) Set(key string, value []byte, options *services.DistributedCacheEntryOptions) error {
	c.called(key, string(value))
	return c.DistributedCache.Set(key, value, options)
}

func (c *recordingCache) Remove(key string) error {
	c.called(key)
	return c.DistributedCache.Remove(key)
}

// host is one server over the shared stores.
type host struct {
	*integration_common.WicketPipeline
	logs  *logBuffer
	cache *recordingCache
}

// newHost starts a server over stores. Servers over the same stores name the
// same issuer, as the instances of one deployment do.
func newHost(t *testing.T, stores *tables, mode storage.HandleStorage, configure ...func(*integration_common.WicketPipeline)) *host {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	h := &host{WicketPipeline: pipeline, logs: &logBuffer{}, cache: &recordingCache{DistributedCache: services_memory.NewMemoryDistributedCache()}}
	godi.GetRequired[*config_options.WicketOptions](pipeline.Root).IssuerUri = issuer
	cfg := pipeline.Root.ServerConfig()
	cfg.SetLogger(slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	cfg.SetAuthorizationCodeStore(stores.codes)
	cfg.SetRefreshTokenStore(stores.refresh)
	cfg.SetReferenceTokenStore(stores.reference)
	cfg.SetDeviceFlowStore(stores.devices)
	cfg.SetDistributedCache(h.cache)
	cfg.SetHandleStorage(mode)
	cfg.SetRefreshTokenConsumption(services.RefreshTokenMarkedOnRedemption)

	client := storage_models.NewClient()
	client.ClientId = clientId
	clientSecret := storage_models.NewSecret()
	clientSecret.Value = utils.Sha256(secret)
	client.ClientSecrets = []*storage_models.Secret{clientSecret}
	require.NoError(t, client.SetAllowedGrantTypes([]string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode}))
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, apiName}
	client.AllowOfflineAccess = true
	client.RequirePkce = false
	client.RequireConsent = false
	client.RedirectUris = []string{redirectUri}
	client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
	client.AccessTokenType = wicket.AccessTokenTypeReference
	client.PollingInterval = new(int)
	pipeline.Clients = append(pipeline.Clients, client)
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	api := storage_models.NewApiResource()
	api.Name = apiName
	api.Scopes = []string{apiName}
	apiSecret := storage_models.NewSecret()
	apiSecret.Value = utils.Sha256(secret)
	api.ApiSecrets = []*storage_models.Secret{apiSecret}
	pipeline.ApiResources = append(pipeline.ApiResources, api)
	scope := storage_models.NewApiScope()
	scope.Name = apiName
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)
	for _, change := range configure {
		change(pipeline)
	}

	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)
	pipeline.BrowserClient.AllowAutoRedirect = false
	require.NoError(t, h.LoginWithPrincipal(user()))
	return h
}

func user() *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(alice))}),
	)))
}

type answer struct {
	status int
	body   string
}

func (a answer) get(name string) string { return gjson.Get(a.body, name).String() }

// send posts form as user. It may be called from any goroutine.
func (h *host) send(path, user string, form url.Values) (answer, error) {
	request, err := http.NewRequest(http.MethodPost, h.TestServer.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(user, secret)
	response, err := h.TestServer.Client().Do(request)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return answer{status: response.StatusCode, body: string(body)}, err
}

func (h *host) post(t *testing.T, path, user string, form url.Values) answer {
	t.Helper()
	got, err := h.send(path, user, form)
	require.NoError(t, err)
	return got
}

func redeemCode(code string) url.Values {
	return url.Values{"grant_type": {wicket.GrantTypeAuthorizationCode}, "code": {code}, "redirect_uri": {redirectUri}}
}

func redeemRefresh(refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
}

func pollDevice(deviceCode string) url.Values {
	return url.Values{"grant_type": {wicket.GrantTypeDeviceCode}, "device_code": {deviceCode}}
}

// token redeems form and returns the refresh and the access token.
func (h *host) token(t *testing.T, form url.Values) (refresh, access string) {
	t.Helper()
	got := h.post(t, integration_common.TokenEndpoint, clientId, form)
	require.Equal(t, http.StatusOK, got.status, "token endpoint: %s", got.body)
	refresh, access = got.get("refresh_token"), got.get("access_token")
	require.NotEmpty(t, refresh, got.body)
	require.NotEmpty(t, access, got.body)
	return refresh, access
}

func (h *host) requireInvalidGrant(t *testing.T, form url.Values) {
	t.Helper()
	got := h.post(t, integration_common.TokenEndpoint, clientId, form)
	require.Equal(t, http.StatusBadRequest, got.status, "token endpoint: %s", got.body)
	require.Equal(t, "invalid_grant", got.get("error"), "token endpoint: %s", got.body)
}

// code has the signed-in user authorize the client.
func (h *host) code(t *testing.T) string {
	t.Helper()
	response := h.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId: clientId, ResponseType: "code", Scope: "openid api1 offline_access", RedirectUri: redirectUri, State: "state", Nonce: "nonce",
	})
	require.NotNil(t, response)
	require.NotEmpty(t, response.Code())
	return response.Code()
}

func (h *host) device(t *testing.T) (deviceCode, userCode string) {
	t.Helper()
	got := h.post(t, integration_common.DeviceAuthorization, clientId, url.Values{"scope": {"openid api1 offline_access"}})
	require.Equal(t, http.StatusOK, got.status, "device authorization: %s", got.body)
	return got.get("device_code"), got.get("user_code")
}

// verification runs act with the service behind the device verification page.
func (h *host) verification(act func(context.Context, services.DeviceFlowInteractionService) error) error {
	scope := h.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	return act(context.Background(), godi.GetRequired[services.DeviceFlowInteractionService](scope))
}

func (h *host) approve(userCode string) error {
	return h.verification(func(ctx context.Context, service services.DeviceFlowInteractionService) error {
		return service.Approve(ctx, userCode, user(), "", []string{"openid", apiName, "offline_access"})
	})
}

func (h *host) active(t *testing.T, access string) bool {
	t.Helper()
	got := h.post(t, integration_common.IntrospectionEndpoint, apiName, url.Values{"token": {access}})
	require.Equal(t, http.StatusOK, got.status, "introspection: %s", got.body)
	return gjson.Get(got.body, "active").Bool()
}

func (h *host) userinfo(t *testing.T, access string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, h.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+access)
	response, err := h.TestServer.Client().Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode
}

func (h *host) revoke(t *testing.T, token, hint string) {
	t.Helper()
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	got := h.post(t, integration_common.RevocationEndpoint, clientId, form)
	require.Equal(t, http.StatusOK, got.status, "revocation: %s", got.body)
}

// grants are one unredeemed credential and token of every kind.
type grants struct {
	code, refresh, access, deviceCode, userCode string
}

func (h *host) obtain(t *testing.T) grants {
	t.Helper()
	var g grants
	g.refresh, g.access = h.token(t, redeemCode(h.code(t)))
	g.code = h.code(t)
	g.deviceCode, g.userCode = h.device(t)
	return g
}

func (g grants) handles() []string {
	return []string{g.code, g.refresh, g.access, g.deviceCode, g.userCode}
}

// keys are the hashed keys of g.
func (g grants) keys() grants {
	return grants{
		code:       storage.HandleKey(storage.HandleKindAuthorizationCode, g.code),
		refresh:    storage.HandleKey(storage.HandleKindRefreshToken, g.refresh),
		access:     storage.HandleKey(storage.HandleKindReferenceToken, g.access),
		deviceCode: storage.HandleKey(storage.HandleKindDeviceCode, g.deviceCode),
		userCode:   storage.HandleKey(storage.HandleKindUserCode, g.userCode),
	}
}

// requireRefused checks that no endpoint accepts any value of g.
func (h *host) requireRefused(t *testing.T, g grants) {
	t.Helper()
	h.requireInvalidGrant(t, redeemCode(g.code))
	h.requireInvalidGrant(t, redeemRefresh(g.refresh))
	h.requireInvalidGrant(t, pollDevice(g.deviceCode))
	require.False(t, h.active(t, g.access))
	require.False(t, h.active(t, g.refresh))
	require.Equal(t, http.StatusUnauthorized, h.userinfo(t, g.access))
	for _, hint := range []string{"", wicket.TokenTypeHintsAccessToken, wicket.TokenTypeHintsRefreshToken} {
		h.revoke(t, g.access, hint)
		h.revoke(t, g.refresh, hint)
	}
	require.ErrorIs(t, h.verification(func(ctx context.Context, service services.DeviceFlowInteractionService) error {
		_, err := service.GetAuthorizationContext(ctx, g.userCode)
		return err
	}), services.ErrDeviceFlowUserCodeNotFound)
	require.ErrorIs(t, h.approve(g.userCode), services.ErrDeviceFlowUserCodeNotFound)
	require.ErrorIs(t, h.verification(func(ctx context.Context, service services.DeviceFlowInteractionService) error {
		return service.Deny(ctx, g.userCode)
	}), services.ErrDeviceFlowUserCodeNotFound)
}

// requireUsable redeems every grant of g on h.
func (h *host) requireUsable(t *testing.T, g grants) {
	t.Helper()
	require.True(t, h.active(t, g.access))
	require.Equal(t, http.StatusOK, h.userinfo(t, g.access))
	h.token(t, redeemCode(g.code))
	h.token(t, redeemRefresh(g.refresh))
	require.NoError(t, h.approve(g.userCode))
	h.token(t, pollDevice(g.deviceCode))
}
