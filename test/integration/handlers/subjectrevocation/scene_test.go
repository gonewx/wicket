// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package subjectrevocation covers the revocation of everything a user
// granted: what the endpoints answer for the grants of the user afterwards,
// which grants stay, and what a refresh request that runs meanwhile delivers.
package subjectrevocation

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	clientX     = "revocation.x"
	clientY     = "revocation.y"
	secret      = "secret"
	redirectUri = "https://client.example/callback"

	alice = "alice"
	bob   = "bob"
)

// revocations are the two scopes of a revocation by subject, by the client
// argument that selects them.
var revocations = map[string]string{"every client": "", "one client": clientX}

// consumptions are the ways a host declares what a redemption does to a
// one-time refresh token.
var consumptions = map[string]services.RefreshTokenConsumption{
	"kept":    services.RefreshTokenKeptOnRedemption,
	"marked":  services.RefreshTokenMarkedOnRedemption,
	"removed": services.RefreshTokenRemovedOnRedemption,
}

type setup struct {
	usage       wicket.TokenUsage
	consumption services.RefreshTokenConsumption
	// jwt issues JWT access tokens instead of reference tokens.
	jwt bool
	// users resolves the hints of a CIBA request; nil stands for a host that
	// knows alice and bob by their identifiers.
	users validators.BackchannelAuthenticationUserValidator
	// defaultUsers sets no user validator, whatever users says.
	defaultUsers bool
	// configure changes the server configuration before it is frozen.
	configure func(*di.ServerConfig)
}

type scene struct {
	*integration_common.WicketPipeline

	codes     storage.AuthorizationCodeStore
	devices   storage.DeviceFlowStore
	requests  storage.BackchannelAuthenticationRequestStore
	refresh   storage.RefreshTokenStore
	reference storage.ReferenceTokenStore
	consents  storage.UserConsentStore
	persisted storage.PersistedGrantStore
	// hostStores says that the stores above are those the host set, which
	// hold the grants under their keys, not those of the container.
	hostStores bool
}

// newScene starts a server with two clients that ask for consent, an API, and
// the in-memory stores unless configure sets others.
func newScene(t *testing.T, s setup) *scene {
	t.Helper()
	pipeline := integration_common.NewWicketPipeline()
	cfg := pipeline.Root.ServerConfig()
	cfg.SetRefreshTokenConsumption(s.consumption)
	switch {
	case s.defaultUsers:
	case s.users != nil:
		pipeline.BackchannelAuthenticationUserValidator = s.users
	default:
		pipeline.BackchannelAuthenticationUserValidator = resolvedUsers{alice: principal([]string{alice}), bob: principal([]string{bob})}
	}
	if s.configure != nil {
		s.configure(cfg)
	}
	for _, id := range []string{clientX, clientY} {
		client := storage_models.NewClient()
		client.ClientId = id
		clientSecret := storage_models.NewSecret()
		clientSecret.Value = utils.Sha256(secret)
		client.ClientSecrets = []*storage_models.Secret{clientSecret}
		require.NoError(t, client.SetAllowedGrantTypes([]string{
			wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, wicket.GrantTypeClientCredentials,
			wicket.GrantTypeBackchannelAuthentication,
		}))
		client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api1"}
		client.AllowOfflineAccess = true
		client.RequirePkce = false
		client.RequireConsent = true
		client.AllowRememberConsent = true
		client.RedirectUris = []string{redirectUri}
		client.RefreshTokenUsage = s.usage
		client.AccessTokenType = wicket.AccessTokenTypeReference
		if s.jwt {
			client.AccessTokenType = wicket.AccessTokenTypeJwt
		}
		pipeline.Clients = append(pipeline.Clients, client)
	}
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	api := storage_models.NewApiResource()
	api.Name = "api1"
	api.Scopes = []string{"api1"}
	apiSecret := storage_models.NewSecret()
	apiSecret.Value = utils.Sha256(secret)
	api.ApiSecrets = []*storage_models.Secret{apiSecret}
	pipeline.ApiResources = append(pipeline.ApiResources, api)
	scope := storage_models.NewApiScope()
	scope.Name = "api1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, scope)

	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)
	pipeline.BrowserClient.AllowAutoRedirect = false
	return &scene{
		WicketPipeline: pipeline,
		codes:          godi.GetRequired[storage.AuthorizationCodeStore](pipeline.Root),
		devices:        godi.GetRequired[storage.DeviceFlowStore](pipeline.Root),
		requests:       godi.GetRequired[storage.BackchannelAuthenticationRequestStore](pipeline.Root),
		refresh:        godi.GetRequired[storage.RefreshTokenStore](pipeline.Root),
		reference:      godi.GetRequired[storage.ReferenceTokenStore](pipeline.Root),
		consents:       godi.GetRequired[storage.UserConsentStore](pipeline.Root),
		persisted:      godi.GetRequired[storage.PersistedGrantStore](pipeline.Root),
	}
}

// revoke revokes through the service the host resolves from the root.
func (f *scene) revoke(subjectId, clientId string) error {
	return godi.GetRequired[services.PersistedGrantService](f.Root).
		RemoveAllGrantsAsync(context.Background(), subjectId, clientId, "")
}

// principal is a user with one identity per list of subjects.
func principal(identities ...[]string) *claims.ClaimsPrincipal {
	out := &claims.ClaimsPrincipal{}
	for _, subjectIds := range identities {
		var list []*claims.Claim
		for _, subjectId := range subjectIds {
			list = append(list, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subjectId)))
		}
		out.Identities = append(out.Identities, claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list)))
	}
	return out
}

// follow requests address in the browser and follows redirects within the
// server, through the consent page, which grants every scope and remembers
// it. It stops at the first location that is not the server's, at the login
// page, and at the first location stop accepts, and returns that location.
func (f *scene) follow(t *testing.T, address string, stop func(path string) bool) *url.URL {
	t.Helper()
	server, err := url.Parse(f.TestServer.URL)
	require.NoError(t, err)
	for range 10 {
		f.ConsentResponse = messages.NewConsentResponse()
		f.ConsentResponse.ScopesValuesConsented = []string{"openid", "api1", "offline_access"}
		f.ConsentResponse.RememberConsent = true
		response, err := f.BrowserClient.Get(address)
		require.NoError(t, err)
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, response.StatusCode, "%s: %s", address, body)
		location, err := server.Parse(response.Header.Get("Location"))
		require.NoError(t, err)
		if location.Host != server.Host || isLoginPage(location) || stop != nil && stop(location.Path) {
			return location
		}
		address = location.String()
	}
	t.Fatal("the authorization request does not settle")
	return nil
}

func isLoginPage(location *url.URL) bool {
	return strings.HasSuffix(location.Path, wicket.UIConstantsDefaultRoutePathsLogin)
}

func (f *scene) authorizeUrl(t *testing.T, client, scope, prompt string) string {
	t.Helper()
	extra := url.Values{}
	if prompt != "" {
		extra.Set("prompt", prompt)
	}
	address, err := f.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
		ClientId: client, ResponseType: "code", Scope: scope, RedirectUri: redirectUri, State: "state", Nonce: "nonce", Extra: extra,
	})
	require.NoError(t, err)
	return address.String()
}

// code has the signed-in user authorize client and returns the code.
func (f *scene) code(t *testing.T, client string) string {
	t.Helper()
	return f.codeFor(t, client, "openid api1 offline_access")
}

func (f *scene) codeFor(t *testing.T, client, scope string) string {
	t.Helper()
	location := f.follow(t, f.authorizeUrl(t, client, scope, ""), nil)
	code := location.Query().Get("code")
	require.NotEmpty(t, code, "authorization response: %s", location)
	return code
}

type answer struct {
	status int
	body   string
}

func (a answer) get(name string) string { return gjson.Get(a.body, name).String() }

func (f *scene) post(t *testing.T, path, user string, form url.Values) answer {
	t.Helper()
	got, err := f.send(path, user, form)
	require.NoError(t, err)
	return got
}

// send posts form as user. It may be called from any goroutine.
func (f *scene) send(path, user string, form url.Values) (answer, error) {
	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(user, secret)
	response, err := f.BackChannelClient.Do(request)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return answer{status: response.StatusCode, body: string(body)}, err
}

func redeemCode(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectUri}}
}

func redeemRefresh(refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
}

func pollDevice(deviceCode string) url.Values {
	return url.Values{"grant_type": {wicket.GrantTypeDeviceCode}, "device_code": {deviceCode}}
}

func (f *scene) token(t *testing.T, client string, form url.Values) answer {
	t.Helper()
	got := f.post(t, integration_common.TokenEndpoint, client, form)
	require.Equal(t, http.StatusOK, got.status, "token endpoint: %s", got.body)
	return got
}

func (f *scene) requireInvalidGrant(t *testing.T, client string, form url.Values) {
	t.Helper()
	got := f.post(t, integration_common.TokenEndpoint, client, form)
	require.Equal(t, http.StatusBadRequest, got.status, "token endpoint: %s", got.body)
	require.Equal(t, "invalid_grant", got.get("error"), "token endpoint: %s", got.body)
}

// active introspects token as the API.
func (f *scene) active(t *testing.T, token string) bool {
	t.Helper()
	got := f.post(t, integration_common.IntrospectionEndpoint, "api1", url.Values{"token": {token}})
	require.Equal(t, http.StatusOK, got.status, "introspection: %s", got.body)
	return gjson.Get(got.body, "active").Bool()
}

// userinfo calls the userinfo endpoint with token and returns the status.
func (f *scene) userinfo(t *testing.T, token string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, f.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode
}

// device starts a device authorization of client.
func (f *scene) device(t *testing.T, client string) (deviceCode, userCode string) {
	t.Helper()
	got := f.post(t, integration_common.DeviceAuthorization, client, url.Values{"scope": {"openid api1 offline_access"}})
	require.Equal(t, http.StatusOK, got.status, "device authorization: %s", got.body)
	return got.get("device_code"), got.get("user_code")
}

func (f *scene) approve(t *testing.T, userCode, subjectId string) {
	t.Helper()
	scope := f.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	require.NoError(t, godi.GetRequired[services.DeviceFlowInteractionService](scope).
		Approve(context.Background(), userCode, principal([]string{subjectId}), "", []string{"openid", "api1", "offline_access"}))
}

func pollRequest(authReqId string) url.Values {
	return url.Values{"grant_type": {wicket.GrantTypeBackchannelAuthentication}, "auth_req_id": {authReqId}}
}

// resolvedUsers names the user of a CIBA request by its hint, as a host that
// understands its hints does. A hint that is not listed names nobody yet.
type resolvedUsers map[string]*claims.ClaimsPrincipal

func (u resolvedUsers) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	validation.Subject = u[validation.LoginHint+validation.LoginHintToken+validation.IdTokenHint]
	return nil
}

// request starts a CIBA request of client with one hint and returns its
// auth_req_id.
func (f *scene) request(t *testing.T, client, hintName, hint string) string {
	t.Helper()
	got := f.post(t, integration_common.BackchannelAuthenticationEndpoint, client, url.Values{
		"scope": {"api1 offline_access openid"}, hintName: {hint},
	})
	require.Equal(t, http.StatusOK, got.status, "backchannel authentication: %s", got.body)
	require.NotEmpty(t, got.get("auth_req_id"), got.body)
	return got.get("auth_req_id")
}

// readRequest returns a copy of the stored request.
func (f *scene) readRequest(t *testing.T, authReqId string) storage_models.BackchannelAuthenticationRequest {
	t.Helper()
	read, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), authReqId)
	require.NoError(t, err)
	return *read
}

// settle writes change to the stored request, as the host does when the user
// has decided.
func (f *scene) settle(t *testing.T, authReqId string, change func(*storage_models.BackchannelAuthenticationRequest)) {
	t.Helper()
	settled := f.readRequest(t, authReqId)
	change(&settled)
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), authReqId, &settled, settled.Version))
}

func approveRequest(request *storage_models.BackchannelAuthenticationRequest) {
	request.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
}

// grants are the unredeemed credentials and the tokens of a user at a client.
type grants struct {
	subjectId, client          string
	code, deviceCode, userCode string
	authReqId                  string
	refresh, access            string
	persisted                  string
}

// obtain signs subjectId in and obtains one grant of every kind for client.
func (f *scene) obtain(t *testing.T, subjectId, client string) grants {
	t.Helper()
	require.NoError(t, f.LoginWithPrincipal(principal([]string{subjectId})))
	g := grants{subjectId: subjectId, client: client, persisted: subjectId + "@" + client}
	issued := f.token(t, client, redeemCode(f.code(t, client)))
	g.refresh, g.access = issued.get("refresh_token"), issued.get("access_token")
	require.NotEmpty(t, g.refresh, issued.body)
	require.NotEmpty(t, g.access, issued.body)
	g.code = f.code(t, client)
	g.deviceCode, g.userCode = f.device(t, client)
	f.approve(t, g.userCode, subjectId)
	g.authReqId = f.request(t, client, "login_hint", subjectId)
	f.settle(t, g.authReqId, approveRequest)
	require.NoError(t, f.persisted.Store(context.Background(), &storage_models.PersistedGrant{
		Key: g.persisted, Type: "host", SubjectId: subjectId, ClientId: client,
	}))
	f.requireStored(t, g)
	return g
}

// lookups reads every record of g from its store.
func (f *scene) lookups(g grants) map[string]error {
	ctx := context.Background()
	if f.hostStores {
		g.code = storage.HandleKey(storage.HandleKindAuthorizationCode, g.code)
		g.deviceCode = storage.HandleKey(storage.HandleKindDeviceCode, g.deviceCode)
		g.userCode = storage.HandleKey(storage.HandleKindUserCode, g.userCode)
		g.refresh = storage.HandleKey(storage.HandleKindRefreshToken, g.refresh)
		g.access = storage.HandleKey(storage.HandleKindReferenceToken, g.access)
	}
	_, code := f.codes.GetAuthorizationCode(ctx, g.code)
	_, deviceCode := f.devices.FindByDeviceCode(ctx, g.deviceCode)
	_, userCode := f.devices.FindByUserCode(ctx, g.userCode)
	_, request := f.requests.FindBackchannelAuthenticationRequest(ctx, g.authReqId)
	_, refresh := f.refresh.GetRefreshToken(ctx, g.refresh)
	_, reference := f.reference.GetReferenceToken(ctx, g.access)
	_, consent := f.consents.GetUserConsent(ctx, g.subjectId, g.client)
	_, persisted := f.persisted.Get(ctx, g.persisted)
	return map[string]error{
		"authorization code": code, "device code": deviceCode, "user code": userCode, "CIBA request": request, "refresh token": refresh,
		"reference token": reference, "user consent": consent, "persisted grant": persisted,
	}
}

func (f *scene) requireStored(t *testing.T, g grants) {
	t.Helper()
	for kind, err := range f.lookups(g) {
		require.NoError(t, err, "%s of %s at %s", kind, g.subjectId, g.client)
	}
}

func (f *scene) requireRemoved(t *testing.T, g grants) {
	t.Helper()
	for kind, err := range f.lookups(g) {
		require.ErrorIs(t, err, storage.ErrNotFound, "%s of %s at %s", kind, g.subjectId, g.client)
	}
}
