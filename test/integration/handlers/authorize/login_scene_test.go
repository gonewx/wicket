// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

const (
	sceneBase         = "http://server.test"
	sceneClient       = "web"
	sceneOtherClient  = "other"
	sceneClientSecret = "web-secret"
	sceneRedirect     = "https://web.example/callback"
	sceneObjectKeyId  = "object-key"
	sceneRegisterPath = "/register"
	sceneObjectHost   = "request-objects.example"

	promptParameter = wicket.AuthorizeRequestPrompt
	maxAgeParameter = wicket.AuthorizeRequestMaxAge
	hintParameter   = wicket.AuthorizeRequestIdTokenHint
)

// The host pages run in the process of the test and the clock is the one of
// a synctest bubble, so no test waits for real time.

// requestForm is a way a client can hand over its authorization request.
type requestForm string

const (
	formPlain     requestForm = "plain parameters"
	formValue     requestForm = "request object by value"
	formReference requestForm = "request object by reference"
	formPushed    requestForm = "pushed request"
	formStored    requestForm = "stored parameters"
)

var (
	parameterForms = []requestForm{formPlain, formValue, formReference, formPushed}
	requestForms   = append(slices.Clone(parameterForms), formStored)
)

// objectHost answers the requests for request objects by reference without a
// network and leaves every other request to the transport of the process.
type objectHost struct{ objects sync.Map }

var requestObjects = &objectHost{}

func (h *objectHost) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != sceneObjectHost {
		return http.DefaultTransport.RoundTrip(r)
	}
	recorder := httptest.NewRecorder()
	if object, ok := h.objects.Load(r.URL.String()); ok {
		_, _ = io.WriteString(recorder, object.(string))
	} else {
		recorder.WriteHeader(http.StatusNotFound)
	}
	return recorder.Result(), nil
}

// sceneKeys is a signing credential store and a validation keys store whose
// content a test changes while the server runs.
type sceneKeys struct {
	mu         sync.Mutex
	credential *tokens.SigningCredentials
	signErr    error
	published  []*models.SecurityKeyInfo
	publishErr error
}

func newEcKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func newSceneKeys(t *testing.T) *sceneKeys {
	t.Helper()
	k := &sceneKeys{}
	k.rotate(t, "first")
	return k
}

// rotate signs with a new key from now on and publishes it with the others.
func (k *sceneKeys) rotate(t *testing.T, id string) {
	t.Helper()
	key := newEcKey(t)
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm("ES256"), tokens.WithKid(id))
	require.NoError(t, err)
	k.set(func() {
		k.credential = credential
		k.published = append(slices.Clone(k.published), &models.SecurityKeyInfo{Key: &key.PublicKey, SigningAlgorithm: "ES256", KeyId: id})
	})
}

func (k *sceneKeys) set(change func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	change()
}

func (k *sceneKeys) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.credential, k.signErr
}

func (k *sceneKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.published, k.publishErr
}

// ticketStore keeps the tickets of the host's login cookie. Instances of the
// server that share it share the logins.
type ticketStore struct {
	mu      sync.Mutex
	next    int
	tickets map[string]*claims.ClaimsPrincipal
	// readErr fails every read of a ticket.
	readErr error
	// cookie is the name of the cookie that holds the ticket.
	cookie string
}

func newTicketStore() *ticketStore {
	return &ticketStore{tickets: map[string]*claims.ClaimsPrincipal{}, cookie: "login"}
}

func (s *ticketStore) put(principal *claims.ClaimsPrincipal) *http.Cookie {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	id := fmt.Sprintf("ticket-%d", s.next)
	s.tickets[id] = principal
	return &http.Cookie{Name: s.cookie, Value: id, Path: "/"}
}

func (s *ticketStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tickets)
}

func (s *ticketStore) failReads(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readErr = err
}

// ticketHandler is the cookie handler of the host.
type ticketHandler struct {
	store    *ticketStore
	request  *http.Request
	response http.ResponseWriter
}

var _ auth.SignInHandler = (*ticketHandler)(nil)

func (h *ticketHandler) Initialize(request *http.Request, response http.ResponseWriter, _ *auth.Scheme) error {
	h.request, h.response = request, response
	return nil
}

func (h *ticketHandler) Authenticate() (*auth.Result, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if h.store.readErr != nil {
		return nil, h.store.readErr
	}
	cookie, err := h.request.Cookie(h.store.cookie)
	if err != nil || h.store.tickets[cookie.Value] == nil {
		return auth.NoResult(), nil
	}
	return &auth.Result{Principal: h.store.tickets[cookie.Value], Properties: auth.NewProperties()}, nil
}

func (h *ticketHandler) SignIn(user *claims.ClaimsPrincipal, _ *auth.Properties) error {
	http.SetCookie(h.response, h.store.put(user))
	return nil
}

func (h *ticketHandler) SignOut(*auth.Properties) error {
	http.SetCookie(h.response, &http.Cookie{Name: h.store.cookie, Path: "/", MaxAge: -1})
	return nil
}

func (h *ticketHandler) Challenge(*auth.Properties) error { return nil }
func (h *ticketHandler) Forbid(*auth.Properties) error    { return nil }

// valuesStore is a store of authorization parameters.
type valuesStore struct {
	mu     sync.Mutex
	next   int
	stored map[string]url.Values
}

func cloneParameters(values url.Values) url.Values {
	cloned := url.Values{}
	for key, list := range values {
		cloned[key] = slices.Clone(list)
	}
	return cloned
}

func (s *valuesStore) Write(_ context.Context, message *messages.Message[url.Values]) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	handle := fmt.Sprintf("handle-%d", s.next)
	s.stored[handle] = cloneParameters(message.Data)
	return handle, nil
}

func (s *valuesStore) Read(_ context.Context, handle string) (*messages.Message[url.Values], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	values, ok := s.stored[handle]
	if !ok {
		return nil, errors.New("no such handle")
	}
	return messages.NewMessage[url.Values](cloneParameters(values)), nil
}

func (s *valuesStore) Delete(_ context.Context, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.stored, handle)
	return nil
}

// logRecord is a log record of the server.
type logRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

func (r logRecord) String() string { return fmt.Sprint(r.level, " ", r.message, " ", r.attrs) }

type logCapture struct {
	mu      sync.Mutex
	records []logRecord
}

type captureHandler struct {
	capture *logCapture
	attrs   []slog.Attr
}

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h captureHandler) WithGroup(string) slog.Handler            { return h }
func (h captureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.attrs = append(slices.Clone(h.attrs), attrs...)
	return h
}

func (h captureHandler) Handle(_ context.Context, r slog.Record) error {
	record := logRecord{level: r.Level, message: r.Message, attrs: map[string]string{}}
	for _, attr := range h.attrs {
		record.attrs[attr.Key] = attr.Value.String()
	}
	r.Attrs(func(attr slog.Attr) bool {
		record.attrs[attr.Key] = attr.Value.String()
		return true
	})
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	h.capture.records = append(h.capture.records, record)
	return nil
}

func (c *logCapture) find(level slog.Level, part string) []logRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found []logRecord
	for _, record := range c.records {
		if record.level == level && strings.Contains(record.message, part) {
			found = append(found, record)
		}
	}
	return found
}

func (c *logCapture) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = nil
}

// processTransport serves the requests of a browser with handler.
type processTransport struct{ handler http.Handler }

func (t *processTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	served := r.Clone(r.Context())
	served.RequestURI = r.URL.RequestURI()
	served.RemoteAddr = "192.0.2.1:1234"
	if served.Body == nil {
		served.Body = http.NoBody
	}
	served.Host = r.URL.Host
	recorder := httptest.NewRecorder()
	t.handler.ServeHTTP(recorder, served)
	response := recorder.Result()
	response.Request = r
	return response, nil
}

type sceneOptions struct {
	// client changes the client before the server starts.
	client func(*storage_models.Client)
	// configure changes the server before it starts.
	configure func(*di.Root)
	// form is the form of the requests; formStored gives the server a store
	// of authorization parameters.
	form requestForm
	// keys replaces the signing keys, tickets the tickets of the logins.
	keys    *sceneKeys
	tickets *ticketStore
	// noKeySource leaves the server without any source of credentials.
	noKeySource bool
	// noAccountCreation leaves the server without an account creation page.
	noAccountCreation bool
}

type loginScene struct {
	t         *testing.T
	form      requestForm
	root      *di.Root
	handler   http.Handler
	browser   *http.Client
	keys      *sceneKeys
	tickets   *ticketStore
	pushed    *storage_memory.MemoryPushedAuthorizationRequestStore
	logs      *logCapture
	objectKey *ecdsa.PrivateKey
	hostPages *http.ServeMux
	// schemes, when set, replaces the scheme provider SignIn works with.
	schemes func(auth.SchemeProvider) auth.SchemeProvider

	// logins counts the redirects to the login page.
	logins int
	// pending is what the login page signs in, signInErr the outcome.
	pending   *claims.ClaimsPrincipal
	signInErr error
}

// inBubble runs body with a clock of its own.
func inBubble(t *testing.T, o sceneOptions, body func(t *testing.T, s *loginScene)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { body(t, newLoginScene(t, o)) })
}

func newLoginScene(t *testing.T, o sceneOptions) *loginScene {
	t.Helper()
	a := require.New(t)
	s := &loginScene{
		t: t, form: o.form, keys: o.keys, tickets: o.tickets, logs: &logCapture{}, objectKey: newEcKey(t),
		pushed: storage_memory.NewMemoryPushedAuthorizationRequestStore(),
	}
	if s.form == "" {
		s.form = formPlain
	}
	if s.keys == nil {
		s.keys = newSceneKeys(t)
	}
	if s.tickets == nil {
		s.tickets = newTicketStore()
	}

	root, err := di.NewRoot()
	a.NoError(err)
	s.root = root
	cfg := root.ServerConfig()
	cfg.SetLogger(slog.New(captureHandler{capture: s.logs}))
	if !o.noKeySource {
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{s.keys})
		cfg.SetValidationKeysStores([]storage.ValidationKeysStore{s.keys})
	}
	cfg.SetIdentityScopes([]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()})
	scope := storage_models.NewApiScope()
	scope.Name = "api"
	cfg.SetApiScopes([]*storage_models.ApiScope{scope})

	client := s.newClient(sceneClient)
	if o.client != nil {
		o.client(client)
	}
	cfg.SetClients([]*storage_models.Client{client, s.newClient(sceneOtherClient)})
	if !o.noAccountCreation {
		cfg.SetAccountCreationUrl(sceneRegisterPath)
	}
	cfg.SetJwtRequestUriHttpClient(&http.Client{Transport: requestObjects})
	cfg.SetPushedAuthorizationRequestStore(s.pushed)
	cfg.SetPushedAuthorizationDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	if s.form == formStored {
		cfg.SetAuthorizationParametersMessageStore(&valuesStore{stored: map[string]url.Values{}})
	}
	cfg.SetAuthenticationHandlerProvider(wicket.DefaultCookieAuthenticationScheme, func(godi.Provider) auth.Handler {
		return &ticketHandler{store: s.tickets}
	})
	a.NoError(godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "ticket")))

	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.IssuerUri = sceneBase
	options.Endpoints.EnableJwtRequestUri = true
	options.KeyManagement.Enabled = false
	options.UserInteraction.LoginUrl = "/login"
	options.UserInteraction.LoginReturnUrlParameter = "returnUrl"
	options.UserInteraction.LogoutUrl = "/logout"
	options.UserInteraction.ConsentUrl = "/consent"
	options.UserInteraction.ConsentReturnUrlParameter = "returnUrl"
	options.UserInteraction.CustomRedirectReturnUrlParameter = "returnUrl"
	options.UserInteraction.ErrorUrl = "/error"
	if o.configure != nil {
		o.configure(root)
	}
	if !cfg.PushedAuthorizationRequestsEnabled() {
		cfg.EnablePushedAuthorizationRequests(pushedauth.Options{InteractionGracePeriod: 24 * time.Hour})
	}
	cfg.AllowInMemoryFallback()
	cfg.Freeze()

	srv, err := server.DefaultServer(root)
	a.NoError(err)
	mux := http.NewServeMux()
	s.hostPages = mux
	mux.HandleFunc("/host/signin", s.serveSignIn)
	mux.HandleFunc("/host/consent", s.serveConsent)
	mux.HandleFunc("/error", s.serveError)
	s.handler = srv.UseWicket()(mux)
	s.newBrowser()
	t.Cleanup(func() { _ = root.Close() })
	return s
}

func (s *loginScene) newClient(id string) *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = id
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256(sceneClientSecret)
	public, err := jwk.Import(&s.objectKey.PublicKey)
	require.NoError(s.t, err)
	require.NoError(s.t, public.Set(jwk.KeyIDKey, sceneObjectKeyId))
	encoded, err := json.Marshal(public)
	require.NoError(s.t, err)
	objectSecret := storage_models.NewSecret()
	objectSecret.Type = wicket.SecretTypesJsonWebKey
	objectSecret.Value = string(encoded)
	client.ClientSecrets = []*storage_models.Secret{secret, objectSecret}
	require.NoError(s.t, client.SetAllowedGrantTypes(wicket.GrantTypesCode))
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api"}
	client.RequireConsent = false
	client.RequirePkce = false
	client.RedirectUris = []string{sceneRedirect}
	return client
}

// newBrowser goes on with a browser that has no cookies and returns the one
// used before.
func (s *loginScene) newBrowser() *http.Client {
	former := s.browser
	jar, err := cookiejar.New(nil)
	require.NoError(s.t, err)
	s.browser = &http.Client{
		Jar:           jar,
		Transport:     &processTransport{handler: s.handler},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return former
}

func (s *loginScene) serveSignIn(w http.ResponseWriter, r *http.Request) {
	scope := hosting.ScopeFrom(r.Context())
	service := godi.GetRequired[auth.Service](scope)
	if s.schemes != nil {
		service = server.NewWicketAuthenticationService(
			godi.GetRequired[*wicket.Decorator[auth.Service]](scope), s.schemes(godi.GetRequired[auth.SchemeProvider](scope)),
			godi.GetRequired[services.SystemClock](scope), godi.GetRequired[services.UserSession](scope),
			godi.GetRequired[*slog.Logger](scope), godi.GetRequired[*config_options.WicketOptions](scope),
		)
	}
	s.signInErr = service.SignIn(r, w, wicket.DefaultCookieAuthenticationScheme, s.pending, auth.NewProperties())
}

func (s *loginScene) serveConsent(w http.ResponseWriter, r *http.Request) {
	interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
	request, err := interaction.GetAuthorizationContext(r.Context(), r.URL.Query().Get("returnUrl"))
	if err != nil || request == nil {
		http.Error(w, "no authorization request", http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("answer") == "deny" {
		err = interaction.DenyAuthorization(r.Context(), request, "")
	} else {
		err = interaction.GrantConsent(r.Context(), request, &messages.ConsentResponse{ScopesValuesConsented: request.ValidatedResources.RawScopeValues()}, "")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *loginScene) serveError(w http.ResponseWriter, r *http.Request) {
	interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
	message, err := interaction.GetErrorContext(r.Context(), r.URL.Query().Get("errorId"))
	if err != nil || message == nil {
		http.Error(w, "no error message", http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message.Error, "description": message.ErrorDescription, "client": message.RedirectUri})
}

func (s *loginScene) get(target string) *http.Response {
	s.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = sceneBase + target
	}
	response, err := s.browser.Get(target)
	require.NoError(s.t, err)
	return response
}

// ticketOf builds the principal of a login. authTime and idp are left out
// when nil and empty.
func ticketOf(sub string, authTime any, idp string, more ...*claims.Claim) *claims.ClaimsPrincipal {
	var list []*claims.Claim
	if sub != "" {
		list = append(list, &claims.Claim{Type: wicket.JwtClaimTypesSubject, Value: sub})
	}
	if authTime != nil {
		list = append(list, &claims.Claim{Type: wicket.JwtClaimTypesAuthenticationTime, Value: authTime})
	}
	if idp != "" {
		list = append(list, &claims.Claim{Type: wicket.JwtClaimTypesIdentityProvider, Value: idp})
	}
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType(wicket.WicketAuthenticationType),
		claims.WithClaims(append(list, more...)),
	)))
}

// signIn has the host sign principal in.
func (s *loginScene) signIn(principal *claims.ClaimsPrincipal) error {
	s.t.Helper()
	s.pending = principal
	response := s.get("/host/signin")
	require.Equal(s.t, http.StatusOK, response.StatusCode)
	return s.signInErr
}

// authenticate has the host authenticate sub now.
func (s *loginScene) authenticate(sub string) {
	s.t.Helper()
	require.NoError(s.t, s.signIn(ticketOf(sub, time.Now().Unix(), wicket.LocalIdentityProvider)))
}

// plant gives the browser a ticket that did not pass the sign-in of the
// server, such as one written by an earlier version.
func (s *loginScene) plant(principal *claims.ClaimsPrincipal) {
	s.t.Helper()
	target, err := url.Parse(sceneBase)
	require.NoError(s.t, err)
	s.browser.Jar.SetCookies(target, []*http.Cookie{s.tickets.put(principal)})
}

func (s *loginScene) signOut() {
	s.t.Helper()
	target, err := url.Parse(sceneBase)
	require.NoError(s.t, err)
	s.browser.Jar.SetCookies(target, []*http.Cookie{{Name: "login", Path: "/", MaxAge: -1}})
}

// consent answers the consent page behind returnUrl.
func (s *loginScene) consent(returnUrl string, answer string) {
	s.t.Helper()
	response := s.get("/host/consent?" + url.Values{"returnUrl": {returnUrl}, "answer": {answer}}.Encode())
	require.Equal(s.t, http.StatusOK, response.StatusCode)
}

// sceneParameters are the parameters every request of a client starts from.
func sceneParameters(extra url.Values) url.Values {
	values := url.Values{
		wicket.AuthorizeRequestClientId:     {sceneClient},
		wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
		wicket.AuthorizeRequestRedirectUri:  {sceneRedirect},
		wicket.AuthorizeRequestScope:        {wicket.StandardScopesOpenId},
		wicket.AuthorizeRequestState:        {"state"},
		wicket.AuthorizeRequestNonce:        {"nonce"},
	}
	maps.Copy(values, extra)
	return values
}

// compact signs claims as a JWT.
func compact(t *testing.T, key *ecdsa.PrivateKey, kid, kind string, payload map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	if kind != "" {
		require.NoError(t, headers.Set(jws.TypeKey, kind))
	}
	signed, err := jws.Sign(encoded, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func (s *loginScene) requestObject(values url.Values) string {
	s.t.Helper()
	payload := map[string]any{"iss": sceneClient, "aud": sceneBase, "exp": time.Now().Add(24 * time.Hour).Unix()}
	for key := range values {
		payload[key] = values.Get(key)
	}
	return compact(s.t, s.objectKey, sceneObjectKeyId, string(wicket.JwtTypesAuthorizationRequest), payload)
}

// push pushes values and returns the status and the decoded answer.
func (s *loginScene) push(values url.Values) (int, map[string]any) {
	s.t.Helper()
	return s.post("/"+wicket.ProtocolRoutePathsPushedAuthorization, values)
}

func (s *loginScene) post(path string, values url.Values) (int, map[string]any) {
	s.t.Helper()
	request, err := http.NewRequest(http.MethodPost, sceneBase+path, strings.NewReader(values.Encode()))
	require.NoError(s.t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(sceneClient, sceneClientSecret)
	response, err := (&processTransport{handler: s.handler}).RoundTrip(request)
	require.NoError(s.t, err)
	answer := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

// address is the address the client sends the browser to, for a request with
// the extra parameters in the form of the scene.
func (s *loginScene) address(extra url.Values) string {
	s.t.Helper()
	values := sceneParameters(extra)
	outer := url.Values{wicket.AuthorizeRequestClientId: values[wicket.AuthorizeRequestClientId]}
	switch s.form {
	case formValue:
		outer[wicket.AuthorizeRequestResponseType] = values[wicket.AuthorizeRequestResponseType]
		outer.Set(wicket.AuthorizeRequestRequest, s.requestObject(values))
	case formReference:
		object := s.requestObject(values)
		uri := "https://" + sceneObjectHost + "/" + utils.Sha256(object)[:8]
		uri = strings.NewReplacer("+", "-", "=", "").Replace(uri)
		requestObjects.objects.Store(uri, object)
		outer[wicket.AuthorizeRequestResponseType] = values[wicket.AuthorizeRequestResponseType]
		outer.Set(wicket.AuthorizeRequestRequestUri, uri)
	case formPushed:
		status, answer := s.push(values)
		require.Equal(s.t, http.StatusCreated, status, "push answered %v", answer)
		outer.Set(wicket.AuthorizeRequestRequestUri, answer["request_uri"].(string))
	default:
		outer = values
	}
	return "/" + wicket.ProtocolRoutePathsAuthorize + "?" + outer.Encode()
}

// step is where a response of the authorization endpoint sent the browser.
type step struct {
	status int
	// location is the target of a redirect, body the page of a response that
	// is none.
	location, body string
	// page is login, consent, register, error or client; empty for a
	// response that is no redirect.
	page string
	// returnUrl is what a page of the host has to return to.
	returnUrl string
	// code, err and description are what the client receives, err and
	// description also what the error page shows.
	code, err, description string
	// clientAddress is the address of the client the error page got.
	clientAddress string
}

func (s *loginScene) open(target string) step {
	s.t.Helper()
	response := s.get(target)
	result := step{status: response.StatusCode}
	location, err := response.Location()
	if err != nil {
		body, err := io.ReadAll(response.Body)
		require.NoError(s.t, err)
		result.body = string(body)
		return result
	}
	result.location = location.String()
	query := location.Query()
	result.returnUrl = query.Get("returnUrl")
	switch {
	case strings.HasPrefix(location.String(), sceneRedirect):
		result.page = "client"
		result.code, result.err, result.description = query.Get("code"), query.Get("error"), query.Get("error_description")
	case location.Path == "/login":
		result.page = "login"
		s.logins++
	case location.Path == "/error":
		result.page = "error"
		shown := map[string]string{}
		require.NoError(s.t, json.NewDecoder(s.get(location.String()).Body).Decode(&shown))
		result.err, result.description, result.clientAddress = shown["error"], shown["description"], shown["client"]
	default:
		result.page = strings.TrimPrefix(location.Path, "/")
	}
	return result
}

// start sends the browser to the server with a request of the client.
func (s *loginScene) start(extra url.Values) step {
	s.t.Helper()
	return s.open(s.address(extra))
}

// startAtLogin is start for a request that has to reach the login page.
func (s *loginScene) startAtLogin(extra url.Values) step {
	s.t.Helper()
	result := s.start(extra)
	require.Equal(s.t, "login", result.page, "%+v", result)
	return result
}

func (s *loginScene) requireCode(result step) {
	s.t.Helper()
	require.NotEmpty(s.t, result.code, "%+v", result)
}

func (s *loginScene) requireError(result step, want error) {
	s.t.Helper()
	require.Empty(s.t, result.code, "%+v", result)
	require.Equal(s.t, want.Error(), result.err, "%+v", result)
}

func (s *loginScene) requireLoginRequired(result step) {
	s.t.Helper()
	require.Equal(s.t, "client", result.page, "%+v", result)
	s.requireError(result, wicket.AuthorizeErrorsLoginRequired)
}

func (s *loginScene) requirePage(result step, page string) {
	s.t.Helper()
	require.Equal(s.t, page, result.page, "%+v", result)
}

// returned reads the parameters returnUrl brings back, from the address or
// from the store its handle names.
func (s *loginScene) returned(returnUrl string) url.Values {
	s.t.Helper()
	parsed, err := url.Parse(returnUrl)
	require.NoError(s.t, err)
	values := parsed.Query()
	if s.form == formStored {
		store := s.root.ServerConfig().AuthorizationParametersMessageStore()
		message, err := store.Read(context.Background(), values.Get(wicket.AuthorizationParamsStoreMessageStoreIdParameterName))
		require.NoError(s.t, err)
		return message.Data
	}
	return values
}

func (s *loginScene) receiptOf(returnUrl string) string {
	s.t.Helper()
	return s.returned(returnUrl).Get(loginreceipt.Parameter)
}

// changed is returnUrl as a page would write it that changes its parameters.
func (s *loginScene) changed(returnUrl string, change func(url.Values)) string {
	s.t.Helper()
	values := s.returned(returnUrl)
	change(values)
	if s.form == formStored {
		store := s.root.ServerConfig().AuthorizationParametersMessageStore()
		handle, err := store.Write(context.Background(), messages.NewMessage[url.Values](values))
		require.NoError(s.t, err)
		values = url.Values{wicket.AuthorizationParamsStoreMessageStoreIdParameterName: {handle}}
	}
	path, _, _ := strings.Cut(returnUrl, "?")
	return path + "?" + values.Encode()
}

func (s *loginScene) withoutReceipt(returnUrl string) string {
	s.t.Helper()
	return s.changed(returnUrl, func(values url.Values) { values.Del(loginreceipt.Parameter) })
}

// redeem exchanges code and returns the claims of the identity token, or nil
// when there is none.
func (s *loginScene) redeem(code string) map[string]any {
	s.t.Helper()
	status, answer := s.post(integration_common.TokenEndpoint, url.Values{
		"grant_type":   {wicket.GrantTypeAuthorizationCode},
		"code":         {code},
		"redirect_uri": {sceneRedirect},
	})
	require.Equal(s.t, http.StatusOK, status, "%v", answer)
	require.NotEmpty(s.t, answer["access_token"])
	token, _ := answer["id_token"].(string)
	if token == "" {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	require.NoError(s.t, err)
	decoded := map[string]any{}
	require.NoError(s.t, json.Unmarshal(payload, &decoded))
	return decoded
}

// refusals are the records of the requests refused for want of a login.
func (s *loginScene) refusals() []logRecord {
	return append(s.logs.find(slog.LevelInfo, "required login"), s.logs.find(slog.LevelWarn, "required login")...)
}

// lastRefusal is the receipt state and the reason of the latest refusal.
func (s *loginScene) lastRefusal() (string, string) {
	s.t.Helper()
	found := s.refusals()
	require.NotEmpty(s.t, found, "no refusal was logged")
	last := found[len(found)-1]
	return last.attrs["receipt"], last.attrs["reason"]
}

func loginParameters(name string, value string) url.Values { return url.Values{name: {value}} }
