// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package resourceisolation covers which API resources and scopes a token
// reaches when an API resource is only served to requests that name it
// (RequireResourceGap), when a request names resources (RFC 8707), and when
// the user grants a request in part.
package resourceisolation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	client_messages "github.com/gonewx/wicket/client/messages"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	codeClient     = "isolation.code"
	hybridClient   = "isolation.hybrid"
	implicitClient = "isolation.implicit"
	serviceClient  = "isolation.service"
	deviceClient   = "isolation.device"
	cibaClient     = "isolation.ciba"

	secret      = "secret"
	redirectUri = "https://client.example/callback"
	base        = "https://api.example/"
)

// resource describes an API resource of the scene; its name is short for the
// identifier under base.
type resource struct {
	name     string
	isolated bool
	scopes   string
}

// standardResources are A, B and X, which are isolated, and C, D, R1, R2 and
// R3, which are not. s.read belongs to none of them.
var standardResources = []resource{
	{"A", true, "a.read shared"},
	{"B", true, "b.read shared"},
	{"X", true, "x.read shared"},
	{"C", false, "c.read"},
	{"D", false, "d.read"},
	{"R1", false, "sh"},
	{"R2", false, "sh r2.read"},
	{"R3", false, "sh"},
}

func identifier(name string) string { return base + strings.ToLower(name) }

func identifiers(names string) []string {
	var out []string
	for _, name := range strings.Fields(names) {
		out = append(out, identifier(name))
	}
	return out
}

// codeStore hands codes out with an empty resource list instead of nil when
// emptyForNil is set, as a store with a non-null array column does.
type codeStore struct {
	storage.AuthorizationCodeStore
	emptyForNil bool
}

func (s *codeStore) TakeAuthorizationCode(ctx context.Context, handle string) (*storage_models.AuthorizationCode, error) {
	code, err := s.AuthorizationCodeStore.TakeAuthorizationCode(ctx, handle)
	if err == nil && s.emptyForNil && code.RequestedResourceGaps == nil {
		code.RequestedResourceGaps = []string{}
	}
	return code, err
}

type scene struct {
	*integration_common.WicketPipeline
	codes      *codeStore
	refresh    *storage_impl.RefreshTokenStore
	references *storage_impl.ReferenceTokenStore
	requests   storage.BackchannelAuthenticationRequestStore
}

// knownUser resolves every hint to alice.
type knownUser struct{}

func (knownUser) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	principal, err := models.NewLocalUser(models.WithLocalUserSubjectId("alice")).CreatePrincipal()
	validation.Subject = principal
	return err
}

// newScene serves resources. configure, when not nil, changes the pipeline
// before it starts.
func newScene(t *testing.T, resources []resource, configure func(*scene)) *scene {
	t.Helper()
	f := &scene{
		WicketPipeline: integration_common.NewWicketPipeline(),
		codes:          &codeStore{AuthorizationCodeStore: storage_impl.NewAuthorizationCodeStore()},
		refresh:        storage_impl.NewRefreshTokenStore(),
		references:     storage_impl.NewReferenceTokenStore(),
		requests:       storage_memory.NewMemoryBackchannelAuthenticationRequestStore(),
	}
	cfg := f.Root.ServerConfig()
	cfg.SetAuthorizationCodeStore(f.codes)
	cfg.SetRefreshTokenStore(f.refresh)
	cfg.SetHandleStorage(storage.HandleStorageHashed)
	cfg.SetBackchannelAuthenticationRequestStore(f.requests)
	f.ReferenceTokenStore = f.references
	f.BackchannelAuthenticationUserValidator = knownUser{}
	user := test.NewTestUser()
	user.SubjectId = "alice"
	user.Username = "alice"
	f.Users = append(f.Users, user)
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId(), storage_models.IdentityResourcesEmail())

	scopes := []string{"s.read"}
	for _, r := range resources {
		api := storage_models.NewApiResource()
		api.Name = identifier(r.name)
		api.RequireResourceGap = r.isolated
		api.Scopes = strings.Fields(r.scopes)
		api.ApiSecrets = []*storage_models.Secret{sharedSecret()}
		f.ApiResources = append(f.ApiResources, api)
		scopes = append(scopes, api.Scopes...)
	}
	scopes = utils.Distinct(scopes)
	for _, name := range scopes {
		scope := storage_models.NewApiScope()
		scope.Name = name
		f.ApiScopes = append(f.ApiScopes, scope)
	}
	for id, grantTypes := range map[string][]string{
		codeClient:     wicket.GrantTypesCode,
		hybridClient:   wicket.GrantTypesHybrid,
		implicitClient: wicket.GrantTypesImplicit,
		serviceClient:  {wicket.GrantTypeClientCredentials},
		deviceClient:   wicket.GrantTypesDeviceFlow,
		cibaClient:     wicket.GrantTypesBackchannelAuthentication,
	} {
		c := storage_models.NewClient()
		c.ClientId = id
		c.ClientSecrets = []*storage_models.Secret{sharedSecret()}
		require.NoError(t, c.SetAllowedGrantTypes(grantTypes))
		c.AllowedScopes = append([]string{"openid", "email"}, scopes...)
		if id == serviceClient {
			c.AllowedScopes = []string{"a.read", "s.read", "c.read"}
		}
		c.AllowOfflineAccess = true
		c.AllowAccessTokensViaBrowser = true
		c.RequirePkce = false
		c.RequireConsent = false
		c.RedirectUris = []string{redirectUri}
		f.Clients = append(f.Clients, c)
	}
	if configure != nil {
		configure(f)
	}
	f.Initialize()
	t.Cleanup(f.TestServer.Close)
	f.BrowserClient.AllowAutoRedirect = false
	require.NoError(t, f.Login("alice"))
	return f
}

func standardScene(t *testing.T) *scene {
	t.Helper()
	return newScene(t, standardResources, nil)
}

func sharedSecret() *storage_models.Secret {
	s := storage_models.NewSecret()
	s.Value = utils.Sha256(secret)
	return s
}

func (f *scene) client(id string) *storage_models.Client {
	return f.Clients[slices.IndexFunc(f.Clients, func(c *storage_models.Client) bool { return c.ClientId == id })]
}

func (f *scene) api(name string) *storage_models.ApiResource {
	return f.ApiResources[slices.IndexFunc(f.ApiResources, func(r *storage_models.ApiResource) bool { return r.Name == identifier(name) })]
}

// request is an authorization request.
type request struct {
	client, responseType, scope string
	// resources are the short names of the resources the request names.
	resources string
	// consent is the scope the user grants on the consent page; empty leaves
	// the client without a consent page.
	consent  string
	remember bool
	mode     string
	prompt   string
	// redirect overrides the redirect_uri; "-" leaves it out.
	redirect string
}

func (r request) parameters() url.Values {
	values := url.Values{
		"client_id": {r.client}, "response_type": {r.responseType}, "scope": {r.scope},
		"redirect_uri": {redirectUri}, "state": {"state-1"}, "nonce": {"nonce-1"},
	}
	switch r.redirect {
	case "":
	case "-":
		values.Del("redirect_uri")
	default:
		values.Set("redirect_uri", r.redirect)
	}
	if r.resources != "" {
		values["resource"] = identifiers(r.resources)
	}
	if r.mode != "" {
		values.Set("response_mode", r.mode)
	}
	if r.prompt != "" {
		values.Set("prompt", r.prompt)
	}
	return values
}

// front is where an authorization request ended: at the client, with the
// values it received, or on the error page.
type front struct {
	*client_messages.AuthorizeResponse
	location  string
	body      string
	errorPage *messages.ErrorMessage
	// visited are the addresses the browser was sent to.
	visited []string
}

// authorize sends r through the browser, answering the consent page.
func (f *scene) authorize(t *testing.T, r request) front {
	t.Helper()
	return f.browse(t, r, r.parameters())
}

// browse sends parameters to the authorization endpoint with the consent
// answer of r and follows the redirects within the server.
func (f *scene) browse(t *testing.T, r request, parameters url.Values) front {
	t.Helper()
	c := f.client(r.client)
	c.RequireConsent = r.consent != ""
	f.ConsentResponse = nil
	if r.consent != "" {
		f.ConsentResponse = &messages.ConsentResponse{ScopesValuesConsented: strings.Fields(r.consent), RememberConsent: r.remember}
	}
	f.ErrorMessage = nil
	next := f.TestServer.URL + integration_common.AuthorizeEndpoint + "?" + parameters.Encode()
	out := front{}
	for range 10 {
		response, err := f.BrowserClient.Get(next)
		require.NoError(t, err)
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		require.NoError(t, err)
		location := response.Header.Get("Location")
		if location == "" {
			out.body = string(body)
			out.errorPage = f.ErrorMessage
			out.AuthorizeResponse = client_messages.NewAuthorizeResponse("")
			return out
		}
		out.visited = append(out.visited, location)
		target, err := response.Request.URL.Parse(location)
		require.NoError(t, err)
		if !strings.HasPrefix(target.String(), f.TestServer.URL+"/") {
			out.location = location
			out.AuthorizeResponse = client_messages.NewAuthorizeResponse(location)
			return out
		}
		next = target.String()
	}
	t.Fatal("too many redirects")
	return out
}

// granted is authorize for a request that must succeed.
func (f *scene) granted(t *testing.T, r request) front {
	t.Helper()
	got := f.authorize(t, r)
	require.Nil(t, got.errorPage, "error page: %+v", got.errorPage)
	require.False(t, got.IsError(), got.location)
	require.NotEmpty(t, got.location, got.body)
	return got
}

type answer struct {
	status int
	body   string
}

func (a answer) get(name string) string { return gjson.Get(a.body, name).String() }

func (f *scene) post(t *testing.T, path, user string, form url.Values) answer {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.TestServer.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(user), secret)
	response, err := f.BackChannelClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return answer{status: response.StatusCode, body: string(body)}
}

// tokens posts form to the token endpoint, naming the resource with the short
// name name unless it is empty.
func (f *scene) tokens(t *testing.T, client, name string, form url.Values) answer {
	t.Helper()
	if name != "" {
		form.Set("resource", identifier(name))
	}
	return f.post(t, integration_common.TokenEndpoint, client, form)
}

func (f *scene) redeemCode(t *testing.T, client, code, name string) answer {
	t.Helper()
	return f.tokens(t, client, name, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectUri}})
}

func (f *scene) refreshWith(t *testing.T, client, handle, name string) answer {
	t.Helper()
	return f.tokens(t, client, name, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {handle}})
}

func requireInvalidTarget(t *testing.T, got answer) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, got.status, got.body)
	require.Equal(t, "invalid_target", got.get("error"))
}

// requireTokens checks that a token response is a success, that it states the
// scope of its access token, and that the token reaches want.
func (f *scene) requireTokens(t *testing.T, want string, got answer) {
	t.Helper()
	require.Equal(t, http.StatusOK, got.status, got.body)
	reach := f.reach(t, got.get("access_token"))
	require.Equal(t, want, reach)
	_, scopes, _ := strings.Cut(reach, "|")
	require.Equal(t, strings.Fields(scopes), sorted(strings.Fields(got.get("scope"))), "the response states another scope")
}

func sorted(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return out
}

// reach describes an access token as "audience | scope", both sorted, with
// the audience in short names and "-" for none.
func (f *scene) reach(t *testing.T, token string) string {
	t.Helper()
	var audience, scopes []string
	if strings.Contains(token, ".") {
		payload := claimsOf(t, token)
		audience, scopes = list(payload["aud"]), list(payload["scope"])
	} else {
		record, err := f.references.GetReferenceToken(t.Context(), storage.HandleKey(storage.HandleKindReferenceToken, token))
		require.NoError(t, err)
		audience = record.Audiences
		for _, claim := range record.Claims {
			if claim.Type == "scope" {
				scopes = append(scopes, claim.Value.(string))
			}
		}
	}
	var names []string
	for _, value := range audience {
		names = append(names, strings.ToUpper(strings.TrimPrefix(value, base)))
	}
	if len(names) == 0 {
		names = []string{"-"}
	}
	return strings.Join(sorted(names), " ") + " | " + strings.Join(sorted(scopes), " ")
}

func list(value any) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, item.(string))
		}
		return out
	}
	return nil
}

// claimsOf decodes the payload of a signed token.
func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "not a JWT: %q", token)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// introspect asks as the resource with the short name name.
func (f *scene) introspect(t *testing.T, name, token string) answer {
	t.Helper()
	got := f.post(t, integration_common.IntrospectionEndpoint, identifier(name), url.Values{"token": {token}})
	require.Equal(t, http.StatusOK, got.status, got.body)
	return got
}

func (f *scene) requireInactive(t *testing.T, name, token string) {
	t.Helper()
	require.Equal(t, "false", f.introspect(t, name, token).get("active"), "%s accepts the token", name)
}

// openCiba opens a CIBA request and returns its id.
func (f *scene) openCiba(t *testing.T, scope, resources string) string {
	t.Helper()
	form := url.Values{"scope": {scope}, "login_hint": {"alice"}}
	if resources != "" {
		form["resource"] = identifiers(resources)
	}
	got := f.post(t, integration_common.BackchannelAuthenticationEndpoint, cibaClient, form)
	require.Equal(t, http.StatusOK, got.status, got.body)
	return got.get("auth_req_id")
}

func (f *scene) storedCiba(t *testing.T, id string) *storage_models.BackchannelAuthenticationRequest {
	t.Helper()
	stored, err := f.requests.FindBackchannelAuthenticationRequest(t.Context(), id)
	require.NoError(t, err)
	return stored
}

// approveCiba approves the request in the store, as a host does, after change
// was applied to it.
func (f *scene) approveCiba(t *testing.T, id string, change func(*storage_models.BackchannelAuthenticationRequest)) {
	t.Helper()
	stored := f.storedCiba(t, id)
	approved := *stored
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	if change != nil {
		change(&approved)
	}
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(t.Context(), id, &approved, stored.Version))
}

func (f *scene) redeemCiba(t *testing.T, id, name string) answer {
	t.Helper()
	return f.tokens(t, cibaClient, name, url.Values{"grant_type": {wicket.GrantTypeBackchannelAuthentication}, "auth_req_id": {id}})
}

// ciba opens, approves and redeems a request without a resource parameter at
// the token endpoint.
func (f *scene) ciba(t *testing.T, scope, resources string) answer {
	t.Helper()
	id := f.openCiba(t, scope, resources)
	f.approveCiba(t, id, nil)
	return f.redeemCiba(t, id, "")
}

// device asks for scope as a device, has the user approve all of it and
// redeems the device code.
func (f *scene) device(t *testing.T, scope string) answer {
	t.Helper()
	opened := f.post(t, integration_common.DeviceAuthorization, deviceClient, url.Values{"scope": {scope}})
	require.Equal(t, http.StatusOK, opened.status, opened.body)
	container := f.Root.CreateScope()
	defer func() { _ = container.Close() }()
	user, err := models.NewLocalUser(models.WithLocalUserSubjectId("alice")).CreatePrincipal()
	require.NoError(t, err)
	require.NoError(t, godi.GetRequired[services.DeviceFlowInteractionService](container).Approve(t.Context(), opened.get("user_code"), user, "", strings.Fields(scope)))
	return f.tokens(t, deviceClient, "", url.Values{"grant_type": {wicket.GrantTypeDeviceCode}, "device_code": {opened.get("device_code")}})
}

func (f *scene) storedRefresh(t *testing.T, handle string) *storage_models.RefreshToken {
	t.Helper()
	stored, err := f.refresh.GetRefreshToken(t.Context(), storage.HandleKey(storage.HandleKindRefreshToken, handle))
	require.NoError(t, err)
	return stored
}

// storeRefresh changes the refresh token under handle in the store.
func (f *scene) storeRefresh(t *testing.T, handle string, change func(*storage_models.RefreshToken)) {
	t.Helper()
	stored := f.storedRefresh(t, handle)
	changed := *stored
	change(&changed)
	require.NoError(t, f.refresh.UpdateRefreshToken(t.Context(), storage.HandleKey(storage.HandleKindRefreshToken, handle), &changed, stored.Version))
}
