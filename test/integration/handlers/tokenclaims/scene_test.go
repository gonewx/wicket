// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package tokenclaims covers which claims of the signed-in user reach the
// access tokens and identity tokens of every grant, and what userinfo,
// introspection and the session checks make of them.
package tokenclaims

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/responses"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	codeClient     = "claims.code"
	hybridClient   = "claims.hybrid"
	implicitClient = "claims.implicit"
	// serviceClient uses the password, the exchange and the client
	// credentials grant.
	serviceClient = "claims.service"
	deviceClient  = "claims.device"
	cibaClient    = "claims.ciba"

	exchangeGrant = "urn:example:exchange"
	secret        = "secret"
	redirectUri   = "https://client.example/callback"
	authTime      = int64(1700000000)
)

func newClaim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

func principal(list ...*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(
		claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list)),
	))
}

// alice is a user as a host signs her in: her own claims together with some of
// the identity token an upstream provider sent. extra claims are appended.
func alice(extra ...*claims.Claim) *claims.ClaimsPrincipal {
	return principal(append([]*claims.Claim{
		newClaim("sub", "alice"), newClaim("auth_time", authTime), newClaim("amr", "pwd"), newClaim("amr", "otp"),
		newClaim("acr", "high"), newClaim("idp", "upstream"), newClaim("name", "Alice"), newClaim("email", "alice@example.com"),
		newClaim("role", "admin"), newClaim("role", "reader"), newClaim("tenant", "t1"),
		newClaim("iss", "https://upstream.example"), newClaim("nonce", "upstream-nonce"),
		newClaim("cnf", map[string]any{"kid": "upstream"}),
	}, extra...)...)
}

// unregistered names the claims of alice no resource of the scene registers
// for every token, and those the server writes itself.
var unregistered = []string{"cnf", "email", "idp", "name", "nonce", "role", "tenant"}

// recordingProfile answers userinfo from the subject it is given or from its
// own user record, and keeps the last request.
type recordingProfile struct {
	fromSubject bool
	last        *contexts.ProfileDataRequestContext
}

func (p *recordingProfile) GetProfileData(ctx *contexts.ProfileDataRequestContext) {
	p.last = ctx
	if p.fromSubject {
		ctx.AddRequestedClaims(ctx.Subject.Claims())
		return
	}
	if sub := ctx.Subject.FindFirst("sub"); sub != nil && sub.Value == "alice" {
		ctx.AddRequestedClaims(alice().Claims())
	}
}

func (p *recordingProfile) IsActive(ctx *contexts.IsActiveContext) { ctx.IsActive = true }

// countingRefreshStore counts the refresh tokens stored.
type countingRefreshStore struct {
	*storage_impl.RefreshTokenStore
	stored int
}

func (s *countingRefreshStore) StoreRefreshToken(ctx context.Context, handle string, token *storage_models.RefreshToken) error {
	s.stored++
	return s.RefreshTokenStore.StoreRefreshToken(ctx, handle, token)
}

// grantSubject answers the password and the exchange grant with a principal.
type grantSubject struct {
	result *validators_models.GrantValidationResult
}

func (g *grantSubject) GrantType() string { return exchangeGrant }

type exchangeValidator struct{ *grantSubject }

func (v exchangeValidator) Validate(ctx *validators_contexts.ExtensionGrantValidationContext) error {
	ctx.Result = v.result
	return nil
}

type passwordValidator struct{ *grantSubject }

func (v passwordValidator) Validate(ctx *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	ctx.Result = v.result
	return nil
}

type setup struct {
	unscoped    bool
	consumption services.RefreshTokenConsumption
	// bindSessions records the session on refresh tokens.
	bindSessions bool
	// hostClaims replaces the default claims service.
	hostClaims services.ClaimsService
	// configure changes the pipeline before it starts.
	configure func(*scene)
}

type scene struct {
	*integration_common.WicketPipeline
	refreshTokens   *countingRefreshStore
	referenceTokens *storage_impl.ReferenceTokenStore
	profile         *recordingProfile
	grant           *grantSubject
	hostClaims      services.ClaimsService
}

func newScene(t *testing.T, s setup) *scene {
	t.Helper()
	f := &scene{
		WicketPipeline:  integration_common.NewWicketPipeline(),
		refreshTokens:   &countingRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
		referenceTokens: storage_impl.NewReferenceTokenStore(),
		profile:         &recordingProfile{},
		grant:           &grantSubject{},
		hostClaims:      s.hostClaims,
	}
	f.signInGrant(alice())
	cfg := f.Root.ServerConfig()
	cfg.SetRefreshTokenStore(f.refreshTokens)
	cfg.SetHandleStorage(storage.HandleStorageHashed)
	f.ReferenceTokenStore = f.referenceTokens
	cfg.SetRefreshTokenConsumption(s.consumption)
	if s.unscoped {
		cfg.AllowUnscopedTokenClaims()
	}
	if s.bindSessions {
		cfg.SetRevokeGrantsOnSessionSubjectChange(true)
		cfg.SetSessionCookieDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	}
	f.addClients()
	f.addResources()
	if s.configure != nil {
		s.configure(f)
	}
	f.Initialize()
	t.Cleanup(f.TestServer.Close)
	f.Profile = f.profile
	f.Options.EmitStateHash = true
	f.serveHostGrants()
	return f
}

func (f *scene) addClients() {
	for id, grantTypes := range map[string][]string{
		codeClient:     wicket.GrantTypesCode,
		hybridClient:   wicket.GrantTypesHybrid,
		implicitClient: wicket.GrantTypesImplicit,
		serviceClient:  {wicket.GrantTypePassword, wicket.GrantTypeClientCredentials, exchangeGrant},
		deviceClient:   wicket.GrantTypesDeviceFlow,
		cibaClient:     wicket.GrantTypesBackchannelAuthentication,
	} {
		c := storage_models.NewClient()
		c.ClientId = id
		clientSecret := storage_models.NewSecret()
		clientSecret.Value = utils.Sha256(secret)
		c.ClientSecrets = []*storage_models.Secret{clientSecret}
		if err := c.SetAllowedGrantTypes(grantTypes); err != nil {
			panic(err)
		}
		c.AllowedScopes = []string{"openid", "email", "orders.read", "plain.read", "teams.read", "lonely.read", "paused.read"}
		c.AllowOfflineAccess = id != implicitClient
		c.AllowAccessTokensViaBrowser = true
		c.RequirePkce = false
		c.RequireConsent = false
		c.RedirectUris = []string{redirectUri}
		f.Clients = append(f.Clients, c)
	}
}

// addResources registers role on the orders API and on the teams.read scope.
// lonely.read belongs to no API and paused.read only to a disabled one; both
// register role as well.
func (f *scene) addResources() {
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId(), storage_models.IdentityResourcesEmail())
	for _, name := range []string{"orders", "plain", "teams", "paused"} {
		api := storage_models.NewApiResource()
		api.Name = "urn:" + name
		api.Scopes = []string{name + ".read"}
		apiSecret := storage_models.NewSecret()
		apiSecret.Value = utils.Sha256(secret)
		api.ApiSecrets = []*storage_models.Secret{apiSecret}
		api.Enabled = name != "paused"
		if name == "orders" {
			api.UserClaims = []string{"role"}
		}
		f.ApiResources = append(f.ApiResources, api)
	}
	for _, name := range []string{"orders", "plain", "teams", "paused", "lonely"} {
		scope := storage_models.NewApiScope()
		scope.Name = name + ".read"
		if name == "teams" || name == "paused" || name == "lonely" {
			scope.UserClaims = []string{"role"}
		}
		f.ApiScopes = append(f.ApiScopes, scope)
	}
}

func (f *scene) client(id string) *storage_models.Client {
	return f.Clients[slices.IndexFunc(f.Clients, func(c *storage_models.Client) bool { return c.ClientId == id })]
}

func (f *scene) api(name string) *storage_models.ApiResource {
	return f.ApiResources[slices.IndexFunc(f.ApiResources, func(r *storage_models.ApiResource) bool { return r.Name == "urn:"+name })]
}

// signInGrant makes the password and the exchange grant answer subject.
func (f *scene) signInGrant(subject *claims.ClaimsPrincipal) {
	f.grant.result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(subject))
}

// hostProvider resolves the token and the authorize handler as the host
// assembles them and everything else from the container.
type hostProvider struct {
	godi.Provider
	scene *scene
}

func (p hostProvider) CreateScope() godi.Scope {
	return hostProvider{Provider: p.Provider.CreateScope(), scene: p.scene}
}

func (p hostProvider) GetService(t reflect.Type) any {
	switch t {
	case reflect.TypeFor[*handlers.TokenHandler]():
		return p.scene.tokenHandler(p.Provider)
	case reflect.TypeFor[*handlers.AuthorizeHandler]():
		if p.scene.hostClaims != nil {
			return p.scene.authorizeHandler(p.Provider)
		}
	}
	return p.Provider.GetService(t)
}

// serveHostGrants serves the token and authorize endpoints from hostProvider,
// and every other path as the pipeline does.
func (f *scene) serveHostGrants() {
	pipeline := f.TestServer.Config.Handler
	host := hosting.ScopeMiddleware(hostProvider{Provider: f.Root, scene: f})(f.Server.UseWicket()(http.NotFoundHandler()))
	f.TestServer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == integration_common.TokenEndpoint || r.URL.Path == integration_common.AuthorizeEndpoint {
			host.ServeHTTP(w, r)
			return
		}
		pipeline.ServeHTTP(w, r)
	})
}

// tokenHandler is the token endpoint of the container with the host's grant
// validators and, when the scene has one, its claims service.
func (f *scene) tokenHandler(p godi.Provider) *handlers.TokenHandler {
	logger := godi.GetRequired[*slog.Logger](p)
	validator := godi.GetRequired[validators.TokenRequestValidator](p).(*validators_impl.TokenRequestValidator)
	validator.ExtensionGrantValidator = validators_impl.NewExtensionGrantValidator([]validators.ExtensionGrantValidator{exchangeValidator{f.grant}}, logger)
	validator.ResourceOwnerValidator = passwordValidator{f.grant}
	generator := godi.GetRequired[responses.TokenResponseGenerator](p)
	if f.hostClaims != nil {
		generator = responses_impl.NewTokenResponseGenerator(
			godi.GetRequired[services.SystemClock](p),
			f.tokenService(p),
			godi.GetRequired[services.RefreshTokenService](p),
			godi.GetRequired[validators.ScopeParser](p),
			godi.GetRequired[storage.ResourceStore](p),
			godi.GetRequired[storage.ClientStore](p),
			logger,
		)
	}
	return handlers.NewTokenHandlerWithOptions(godi.GetRequired[validators.ClientSecretValidator](p), validator, generator, f.Options, logger)
}

func (f *scene) authorizeHandler(p godi.Provider) *handlers.AuthorizeHandler {
	logger := godi.GetRequired[*slog.Logger](p)
	return handlers.NewAuthorizeHandlerWithOptions(
		godi.GetRequired[validators.AuthorizeRequestValidator](p),
		godi.GetRequired[responses.AuthorizeInteractionResponseGenerator](p),
		responses_impl.NewAuthorizeResponseGenerator(
			f.Options,
			godi.GetRequired[services.SystemClock](p),
			f.tokenService(p),
			godi.GetRequired[services.KeyMaterialService](p),
			godi.GetRequired[storage.AuthorizationCodeStore](p),
			godi.GetRequired[services.HandleGenerationService](p),
			logger,
		),
		godi.GetRequired[services.UserSession](p),
		f.Options,
		logger,
	)
}

func (f *scene) tokenService(p godi.Provider) services.TokenService {
	service := services_impl.NewTokenService(
		f.hostClaims,
		godi.GetRequired[storage.ReferenceTokenStore](p),
		godi.GetRequired[services.TokenCreationService](p),
		godi.GetRequired[services.SystemClock](p),
		godi.GetRequired[services.KeyMaterialService](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
		godi.GetRequired[accessor.HttpContextAccessor](p).Request(),
		nil,
	)
	service.SetUnscopedClaims(godi.GetRequired[*di.ServerConfig](p).UnscopedTokenClaimsAllowed())
	return service
}

// answer is the response of an endpoint.
type answer struct {
	status int
	body   string
}

func (a answer) get(name string) string { return gjson.Get(a.body, name).String() }

func (f *scene) post(t *testing.T, path, user string, form url.Values) answer {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(user), secret)
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return answer{status: response.StatusCode, body: string(body)}
}

// token posts to the token endpoint; form holds names and values in turn.
func (f *scene) token(t *testing.T, client string, form ...string) answer {
	t.Helper()
	parameters := url.Values{}
	for i := 0; i < len(form); i += 2 {
		parameters.Set(form[i], form[i+1])
	}
	return f.post(t, integration_common.TokenEndpoint, client, parameters)
}

func (f *scene) granted(t *testing.T, client string, form ...string) answer {
	t.Helper()
	got := f.token(t, client, form...)
	require.Equal(t, http.StatusOK, got.status, "token endpoint: %s", got.body)
	return got
}

// password runs the password grant for scope.
func (f *scene) password(t *testing.T, scope string, form ...string) answer {
	t.Helper()
	return f.granted(t, serviceClient, append([]string{"grant_type", "password", "username", "alice", "password", "alice", "scope", scope}, form...)...)
}

func (f *scene) exchange(t *testing.T, scope string) answer {
	t.Helper()
	return f.granted(t, serviceClient, "grant_type", exchangeGrant, "scope", scope)
}

func (f *scene) redeem(t *testing.T, client, handle string, form ...string) answer {
	t.Helper()
	return f.granted(t, client, append([]string{"grant_type", "refresh_token", "refresh_token", handle}, form...)...)
}

// authorization is what the front channel returned.
type authorization struct {
	code, accessToken, identityToken string
}

func (f *scene) authorize(t *testing.T, client, responseType, scope string, extra url.Values) authorization {
	t.Helper()
	response := f.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId: client, ResponseType: responseType, Scope: scope, RedirectUri: redirectUri, State: "state", Nonce: "request-nonce", Extra: extra,
	})
	require.NotNil(t, response, "error page: %+v", f.ErrorMessage)
	require.False(t, response.IsError(), response.Raw)
	return authorization{code: response.Code(), accessToken: response.AccessToken(), identityToken: response.IdentityToken()}
}

func (f *scene) redeemCode(t *testing.T, client, code string, form ...string) answer {
	t.Helper()
	return f.granted(t, client, append([]string{"grant_type", "authorization_code", "code", code, "redirect_uri", redirectUri}, form...)...)
}

// codeFlow signs alice in and runs the authorization code flow for scope.
func (f *scene) codeFlow(t *testing.T, scope string) answer {
	t.Helper()
	require.NoError(t, f.LoginWithPrincipal(alice()))
	return f.redeemCode(t, codeClient, f.authorize(t, codeClient, "code", scope, nil).code)
}

// deviceFlow has a device ask for requested and alice approve approved.
func (f *scene) deviceFlow(t *testing.T, requested string, approved ...string) answer {
	t.Helper()
	device := f.post(t, integration_common.DeviceAuthorization, deviceClient, url.Values{"scope": {requested}})
	require.Equal(t, http.StatusOK, device.status, device.body)
	scope := f.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	require.NoError(t, godi.GetRequired[services.DeviceFlowInteractionService](scope).Approve(context.Background(), device.get("user_code"), alice(), "", approved))
	return f.granted(t, deviceClient, "grant_type", wicket.GrantTypeDeviceCode, "device_code", device.get("device_code"))
}

func (f *scene) userinfo(t *testing.T, accessToken string) answer {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, f.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return answer{status: response.StatusCode, body: string(body) + response.Header.Get("WWW-Authenticate")}
}

func (f *scene) introspect(t *testing.T, api, token string) map[string]any {
	t.Helper()
	got := f.post(t, integration_common.IntrospectionEndpoint, "urn:"+api, url.Values{"token": {token}})
	require.Equal(t, http.StatusOK, got.status, got.body)
	return object(t, got.body)
}

func object(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out), raw)
	return out
}

// payload decodes the claims of a signed token.
func payload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "not a JWT: %q", token)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return object(t, string(raw))
}

func names(list map[string]any) []string {
	out := []string{}
	for name := range list {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func nameSet(base []string, extra ...string) []string {
	out := append(slices.Clone(base), extra...)
	slices.Sort(out)
	return slices.Compact(out)
}

// accessNames are the claims of every access token for an API that names a
// user, together with extra.
func accessNames(extra ...string) []string {
	return nameSet([]string{"acr", "amr", "aud", "auth_time", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"}, extra...)
}

// identityNames are the claims of every identity token of the token endpoint,
// together with extra.
func identityNames(extra ...string) []string {
	return nameSet([]string{"acr", "amr", "at_hash", "aud", "auth_time", "exp", "iat", "iss", "nbf", "sub"}, extra...)
}

func requireAuthentication(t *testing.T, got map[string]any) {
	t.Helper()
	require.Equal(t, "alice", got["sub"])
	require.Equal(t, float64(authTime), got["auth_time"])
	require.Equal(t, []any{"pwd", "otp"}, got["amr"])
	require.Equal(t, "high", got["acr"])
}

// requireAccessToken checks the exact claims of a JWT access token.
func requireAccessToken(t *testing.T, token string, extra ...string) map[string]any {
	t.Helper()
	got := payload(t, token)
	require.Equal(t, accessNames(extra...), names(got))
	requireAuthentication(t, got)
	if slices.Contains(extra, "role") {
		require.Equal(t, []any{"admin", "reader"}, got["role"])
	}
	return got
}

func requireIdentityToken(t *testing.T, token string, extra ...string) map[string]any {
	t.Helper()
	got := payload(t, token)
	require.Equal(t, identityNames(extra...), names(got))
	requireAuthentication(t, got)
	if slices.Contains(extra, "email") {
		require.Equal(t, "alice@example.com", got["email"])
	}
	return got
}
