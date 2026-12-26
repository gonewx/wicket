// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package signingalgorithms covers which credential signs a token when clients
// and API resources restrict the signing algorithms, and that the hashes in an
// identity token belong to the algorithm it is signed with.
package signingalgorithms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	codeClient     = "signing.code"
	hybridClient   = "signing.hybrid"
	implicitClient = "signing.implicit"
	serviceClient  = "signing.service"
	passwordClient = "signing.password"
	deviceClient   = "signing.device"
	cibaClient     = "signing.ciba"

	secret      = "secret"
	redirectUri = "https://client.example/callback"
	state       = "state-1"
)

// signingKeys holds one private key per algorithm, made on first use.
var signingKeys = map[string]func() crypto.Signer{
	"RS256": sync.OnceValue(newRsaKey),
	"ES256": sync.OnceValue(func() crypto.Signer { return newEcKey(elliptic.P256()) }),
	"ES384": sync.OnceValue(func() crypto.Signer { return newEcKey(elliptic.P384()) }),
}

func newRsaKey() crypto.Signer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

func newEcKey(curve elliptic.Curve) crypto.Signer {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

func credential(t *testing.T, algorithm, kid string) *tokens.SigningCredentials {
	t.Helper()
	made, err := tokens.NewSigningCredentials(signingKeys[algorithm](), tokens.WithAlgorithm(algorithm), tokens.WithKid(kid))
	require.NoError(t, err)
	return made
}

// hostStore is a signing credential store of the host. It counts how often it
// is read and may change its credential after a number of reads.
type hostStore struct {
	mu            sync.Mutex
	current, next *tokens.SigningCredentials
	after, reads  int
}

func (s *hostStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.next != nil && s.reads > s.after {
		return s.next, nil
	}
	return s.current, nil
}

func (s *hostStore) use(credential *tokens.SigningCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current, s.next, s.reads = credential, nil, 0
}

// changeAfter makes the store answer with next once it was read reads times
// from now on.
func (s *hostStore) changeAfter(reads int, next *tokens.SigningCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next, s.after, s.reads = next, reads, 0
}

func (s *hostStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// resourceStore is the resource store of the token endpoint. Looking up API
// resources by name fails while broken is set.
type resourceStore struct {
	storage.ResourceStore
	broken *atomic.Bool
}

func (s resourceStore) FindApiResourcesByName(ctx context.Context, names []string) ([]*storage_models.ApiResource, error) {
	if s.broken.Load() {
		return nil, errors.New("resource store unavailable")
	}
	return s.ResourceStore.FindApiResourcesByName(ctx, names)
}

// logBuffer collects the log of a server.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines returns the log lines that hold every one of parts.
func (b *logBuffer) lines(parts ...string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for line := range strings.Lines(b.buf.String()) {
		if !slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(line, part) }) {
			out = append(out, line)
		}
	}
	return out
}

func (b *logBuffer) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type scene struct {
	*integration_common.WicketPipeline
	stores   []*hostStore
	refresh  *storage_impl.RefreshTokenStore
	requests storage.BackchannelAuthenticationRequestStore
	logs     *logBuffer
	// endpoints replaces endpoints of the server by path, as a host that
	// assembles them itself does.
	endpoints endpoints
}

type endpoints map[string]func(godi.Provider) (hosting.EndpointHandler, error)

func (e endpoints) Find(r *http.Request) (hosting.EndpointHandler, error) {
	if build := e[r.URL.Path]; build != nil {
		return build(hosting.ScopeFrom(r.Context()))
	}
	return nil, nil
}

// knownUser resolves every hint to alice.
type knownUser struct{}

func (knownUser) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	principal, err := alice()
	validation.Subject = principal
	return err
}

func alice() (*claims.ClaimsPrincipal, error) {
	return models.NewLocalUser(models.WithLocalUserSubjectId("alice")).CreatePrincipal()
}

// newScene serves the clients above and an API with the scope orders. It signs
// with credentials, each from a store of its own. configure, when not nil,
// changes the pipeline before it starts.
func newScene(t *testing.T, configure func(*scene), credentials ...*tokens.SigningCredentials) *scene {
	t.Helper()
	f := &scene{
		WicketPipeline: integration_common.NewWicketPipeline(),
		refresh:        storage_impl.NewRefreshTokenStore(),
		requests:       storage_memory.NewMemoryBackchannelAuthenticationRequestStore(),
		logs:           &logBuffer{},
		endpoints:      endpoints{},
	}
	cfg := f.Root.ServerConfig()
	cfg.SetRefreshTokenStore(f.refresh)
	cfg.SetHandleStorage(storage.HandleStorageHashed)
	cfg.SetBackchannelAuthenticationRequestStore(f.requests)
	f.BackchannelAuthenticationUserValidator = knownUser{}
	cfg.SetLogger(slog.New(slog.NewTextHandler(f.logs, nil)))
	user := test.NewTestUser()
	user.SubjectId = "alice"
	user.Username = "alice"
	user.Password = "password"
	f.Users = append(f.Users, user)
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId())
	f.addApi("orders")
	for id, grantTypes := range map[string][]string{
		codeClient:     wicket.GrantTypesCode,
		hybridClient:   wicket.GrantTypesHybrid,
		implicitClient: wicket.GrantTypesImplicit,
		serviceClient:  wicket.GrantTypesClientCredentials,
		passwordClient: {wicket.GrantTypePassword},
		deviceClient:   wicket.GrantTypesDeviceFlow,
		cibaClient:     wicket.GrantTypesBackchannelAuthentication,
	} {
		f.addClient(t, id, grantTypes)
	}
	if configure != nil {
		configure(f)
	}
	for _, client := range f.Clients {
		client.AllowedScopes = nil
		if client.ClientId != serviceClient {
			client.AllowedScopes = []string{"openid"}
		}
		for _, scope := range f.ApiScopes {
			client.AllowedScopes = append(client.AllowedScopes, scope.Name)
		}
	}
	f.Initialize()
	t.Cleanup(f.TestServer.Close)
	f.Options.EmitStateHash = true
	if len(f.endpoints) > 0 {
		own := hosting.NewMiddleware(slog.New(slog.DiscardHandler), f.endpoints).Use(f.TestServer.Config.Handler)
		f.TestServer.Config.Handler = hosting.ScopeMiddleware(f.Root)(own)
	}
	// These replace the developer credential of the pipeline. The container
	// asks for the stores on every request.
	f.signWith(credentials...)
	f.BrowserClient.AllowAutoRedirect = false
	require.NoError(t, f.Login("alice"))
	return f
}

func (f *scene) signWith(credentials ...*tokens.SigningCredentials) {
	f.stores = nil
	var stores []storage.SigningCredentialStore
	for _, credential := range credentials {
		store := &hostStore{current: credential}
		f.stores = append(f.stores, store)
		stores = append(stores, store)
	}
	f.SigningCredentialStores = stores
}

func (f *scene) addClient(t *testing.T, id string, grantTypes []string) {
	t.Helper()
	c := storage_models.NewClient()
	c.ClientId = id
	c.ClientSecrets = []*storage_models.Secret{sharedSecret()}
	require.NoError(t, c.SetAllowedGrantTypes(grantTypes))
	c.AllowOfflineAccess = true
	c.AllowAccessTokensViaBrowser = true
	c.RequirePkce = false
	c.RequireConsent = false
	c.RedirectUris = []string{redirectUri}
	f.Clients = append(f.Clients, c)
}

// addApi adds an API resource with one scope of the same name.
func (f *scene) addApi(name string, algorithms ...string) {
	scope := storage_models.NewApiScope()
	scope.Name = name
	f.ApiScopes = append(f.ApiScopes, scope)
	api := storage_models.NewApiResource()
	api.Name = identifier(name)
	api.Scopes = []string{name}
	api.AllowedAccessTokenSigningAlgorithms = algorithms
	f.ApiResources = append(f.ApiResources, api)
}

func (f *scene) api(name string) *storage_models.ApiResource {
	return f.ApiResources[slices.IndexFunc(f.ApiResources, func(r *storage_models.ApiResource) bool { return r.Name == identifier(name) })]
}

func identifier(name string) string { return "https://api.example/" + name }

func sharedSecret() *storage_models.Secret {
	s := storage_models.NewSecret()
	s.Value = utils.Sha256(secret)
	return s
}

func (f *scene) client(id string) *storage_models.Client {
	return f.Clients[slices.IndexFunc(f.Clients, func(c *storage_models.Client) bool { return c.ClientId == id })]
}

// request is an authorization request.
type request struct {
	client, responseType, scope string
	// resources are the short names of the API resources the request names.
	resources string
	prompt    string
	// consent is the scope the user grants when asked.
	consent string
}

func (r request) parameters() url.Values {
	values := url.Values{
		"client_id": {r.client}, "response_type": {r.responseType}, "scope": {r.scope},
		"redirect_uri": {redirectUri}, "state": {state}, "nonce": {"nonce-1"},
	}
	for _, name := range strings.Fields(r.resources) {
		values.Add("resource", identifier(name))
	}
	if r.prompt != "" {
		values.Set("prompt", r.prompt)
	}
	return values
}

// front is where an authorization request ended.
type front struct {
	// values are what the client received; nil when the browser was not sent
	// to it.
	values url.Values
	// visited are the addresses the browser was sent to.
	visited   []string
	errorPage *messages.ErrorMessage
}

func (r front) get(name string) string { return r.values.Get(name) }

func (f *scene) authorize(t *testing.T, r request) front {
	t.Helper()
	return f.browse(t, r, r.parameters())
}

// browse sends parameters to the authorization endpoint and follows the
// redirects within the server, answering the consent page as r says.
func (f *scene) browse(t *testing.T, r request, parameters url.Values) front {
	t.Helper()
	f.ConsentResponse = nil
	if r.consent != "" {
		f.ConsentResponse = &messages.ConsentResponse{ScopesValuesConsented: strings.Fields(r.consent)}
	}
	f.ErrorMessage = nil
	next := f.TestServer.URL + integration_common.AuthorizeEndpoint + "?" + parameters.Encode()
	var out front
	for range 10 {
		response, err := f.BrowserClient.Get(next)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		location := response.Header.Get("Location")
		if location == "" {
			out.errorPage = f.ErrorMessage
			return out
		}
		out.visited = append(out.visited, location)
		target, err := response.Request.URL.Parse(location)
		require.NoError(t, err)
		if !strings.HasPrefix(target.String(), f.TestServer.URL+"/") {
			require.True(t, strings.HasPrefix(location, redirectUri), location)
			raw := target.RawQuery
			if raw == "" {
				raw = target.EscapedFragment()
			}
			out.values, err = url.ParseQuery(raw)
			require.NoError(t, err)
			return out
		}
		next = target.String()
	}
	t.Fatal("too many redirects")
	return out
}

// firstStop sends parameters to the authorization endpoint and returns the
// path the browser is sent to first.
func (f *scene) firstStop(t *testing.T, parameters url.Values) string {
	t.Helper()
	response, err := f.BrowserClient.Get(f.TestServer.URL + integration_common.AuthorizeEndpoint + "?" + parameters.Encode())
	require.NoError(t, err)
	_ = response.Body.Close()
	target, err := response.Request.URL.Parse(response.Header.Get("Location"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(target.String(), f.TestServer.URL+"/"), "sent to %s", target)
	return target.Path
}

// signOut ends the session of the browser. The login page signs alice in
// again when a request sends the browser there.
func (f *scene) signOut(t *testing.T) {
	t.Helper()
	f.RemoveLoginCookie()
	user, err := alice()
	require.NoError(t, err)
	f.Subject = user
}

// granted is authorize for a request that must succeed.
func (f *scene) granted(t *testing.T, r request) front {
	t.Helper()
	got := f.authorize(t, r)
	require.NotNil(t, got.values, "visited %v, error page %+v", got.visited, got.errorPage)
	require.Empty(t, got.get("error"))
	return got
}

type answer struct {
	status int
	body   string
}

func (a answer) get(name string) string { return gjson.Get(a.body, name).String() }

func (f *scene) post(t *testing.T, path, client string, form url.Values) answer {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.TestServer.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(client), secret)
	response, err := f.BackChannelClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return answer{status: response.StatusCode, body: string(body)}
}

// tokens posts form to the token endpoint, naming the API resource with the
// short name resource unless it is empty.
func (f *scene) tokens(t *testing.T, client, resource string, form url.Values) answer {
	t.Helper()
	if resource != "" {
		form.Set("resource", identifier(resource))
	}
	return f.post(t, integration_common.TokenEndpoint, client, form)
}

func (f *scene) redeem(t *testing.T, client, code, resource string) answer {
	t.Helper()
	return f.tokens(t, client, resource, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectUri}})
}

func (f *scene) refreshWith(t *testing.T, handle, resource string) answer {
	t.Helper()
	return f.tokens(t, codeClient, resource, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {handle}})
}

// openCiba opens a CIBA request that names resources and approves it.
func (f *scene) openCiba(t *testing.T, scope, resources string) string {
	t.Helper()
	form := url.Values{"scope": {scope}, "login_hint": {"alice"}}
	for _, name := range strings.Fields(resources) {
		form.Add("resource", identifier(name))
	}
	got := f.post(t, integration_common.BackchannelAuthenticationEndpoint, cibaClient, form)
	require.Equal(t, http.StatusOK, got.status, got.body)
	id := got.get("auth_req_id")
	stored, err := f.requests.FindBackchannelAuthenticationRequest(t.Context(), id)
	require.NoError(t, err)
	approved := *stored
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(t.Context(), id, &approved, stored.Version))
	return id
}

func (f *scene) redeemCiba(t *testing.T, id, resource string) answer {
	t.Helper()
	return f.tokens(t, cibaClient, resource, url.Values{"grant_type": {wicket.GrantTypeBackchannelAuthentication}, "auth_req_id": {id}})
}

// device asks for scope as a device, has alice approve all of it and redeems
// the device code.
func (f *scene) device(t *testing.T, scope string) answer {
	t.Helper()
	opened := f.post(t, integration_common.DeviceAuthorization, deviceClient, url.Values{"scope": {scope}})
	require.Equal(t, http.StatusOK, opened.status, opened.body)
	container := f.Root.CreateScope()
	defer func() { _ = container.Close() }()
	user, err := alice()
	require.NoError(t, err)
	require.NoError(t, godi.GetRequired[services.DeviceFlowInteractionService](container).Approve(t.Context(), opened.get("user_code"), user, "", strings.Fields(scope)))
	return f.tokens(t, deviceClient, "", url.Values{"grant_type": {wicket.GrantTypeDeviceCode}, "device_code": {opened.get("device_code")}})
}

// requireSigned checks that got holds an access token signed with algorithm.
func requireSigned(t *testing.T, algorithm string, got answer) {
	t.Helper()
	require.Equal(t, http.StatusOK, got.status, got.body)
	require.Equal(t, algorithm, algorithmOf(t, got.get("access_token")))
}

func requireInvalidTarget(t *testing.T, got answer) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, got.status, got.body)
	require.Equal(t, "invalid_target", got.get("error"))
}

const conflictText = "access token refused: its API resources accept no common signing algorithm"

// requireConflictLogged checks that want refusals of client since the last
// check name the lists of c and d.
func (f *scene) requireConflictLogged(t *testing.T, client string, want int) {
	t.Helper()
	all := f.logs.lines(conflictText)
	require.Len(t, all, want)
	require.Len(t, f.logs.lines("level=WARN", conflictText, "clientId="+client+" ", identifier("c")+": ES384", identifier("d")+": RS256"), want, "%v", all)
	f.logs.reset()
}

func requireServerError(t *testing.T, got answer) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, got.status, got.body)
	require.Equal(t, "Internal Server Error", strings.TrimSpace(got.body))
}

func decodePart(t *testing.T, token string, index int) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "not a JWT: %q", token)
	raw, err := base64.RawURLEncoding.DecodeString(parts[index])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func algorithmOf(t *testing.T, token string) string {
	t.Helper()
	algorithm, _ := decodePart(t, token, 0)["alg"].(string)
	return algorithm
}

// hashOf is the value of a hash claim in a token signed with algorithm: the
// left half of the digest of the hash function the algorithm names.
func hashOf(t *testing.T, algorithm, value string) string {
	t.Helper()
	function, known := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[algorithm[2:]]
	require.True(t, known, algorithm)
	digest := function.New()
	digest.Write([]byte(value))
	sum := digest.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// requireIdentityToken checks the algorithm of an identity token and that its
// hashes are those of hashed, by claim, and no others.
func requireIdentityToken(t *testing.T, token, algorithm string, hashed map[string]string) {
	t.Helper()
	require.Equal(t, algorithm, algorithmOf(t, token), "the identity token")
	want, got := map[string]any{}, map[string]any{}
	for claim, value := range hashed {
		want[claim] = hashOf(t, algorithm, value)
	}
	for claim, value := range decodePart(t, token, 1) {
		if strings.HasSuffix(claim, "_hash") {
			got[claim] = value
		}
	}
	require.Equal(t, want, got, "the hashes in a token signed with %s", algorithm)
}
