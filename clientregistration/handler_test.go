// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const testBaseUrl = "https://op.example"

var testNow = time.Date(2026, 11, 21, 8, 0, 0, 0, time.UTC)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

// features is a feature declaration of the assembly under test.
type features struct {
	privateKeyJwt       bool
	dpop                bool
	pushedAuthorization bool
	mutualTls           bool
	highSecurityProfile bool
}

func (f features) PrivateKeyJwtEnabled() bool { return f.privateKeyJwt }
func (f features) PrivateKeyJwtSigningAlgorithms() []string {
	if !f.privateKeyJwt {
		return nil
	}
	return []string{"ES256", "PS256"}
}
func (f features) DPoPEnabled() bool                        { return f.dpop }
func (f features) PushedAuthorizationRequestsEnabled() bool { return f.pushedAuthorization }
func (f features) ClientCertificateAuthenticationEnabled() bool {
	return f.mutualTls
}
func (f features) ClientCertificateMethodEnabled(string) bool { return f.mutualTls }
func (f features) HighSecurityProfileEnabled() bool           { return f.highSecurityProfile }

// allFeatures enables every feature client metadata can require.
var allFeatures = features{privateKeyJwt: true, dpop: true, pushedAuthorization: true, mutualTls: true}

// permissiveValidator accepts every client, as a host replacing the default
// validator might.
type permissiveValidator struct{}

func (permissiveValidator) Validate(*validators_contexts.ClientConfigurationValidationContext) {}

// recordingStore is the in-memory store with a count of registrations and
// an optional run of identifier collisions, a count of updates with an
// optional hook run before each, a count of removals with an optional hook
// run before each, and an optional failure of registration reads.
type recordingStore struct {
	*storage_memory.MemoryClientRegistrationStore
	mu         sync.Mutex
	attempts   int
	collisions int
	ids        []string
	// updates counts UpdateClientRegistration calls; onUpdate, when set,
	// runs before each with its number and fails it with a non-nil error.
	updates  int
	onUpdate func(update int) error
	// removals counts RemoveClientRegistration calls and records the
	// revision each expected; onRemove, when set, runs before each with its
	// number and fails it with a non-nil error.
	removals         int
	removedRevisions []int
	onRemove         func(removal int) error
	// findFailure, when set, fails FindClientRegistration.
	findFailure error
}

func (s *recordingStore) RemoveClientRegistration(ctx context.Context, clientId string, expectedRevision int) error {
	s.mu.Lock()
	s.removals++
	s.removedRevisions = append(s.removedRevisions, expectedRevision)
	removal, hook := s.removals, s.onRemove
	s.mu.Unlock()
	if hook != nil {
		if err := hook(removal); err != nil {
			return err
		}
	}
	return s.MemoryClientRegistrationStore.RemoveClientRegistration(ctx, clientId, expectedRevision)
}

func (s *recordingStore) removalCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removals
}

// recordingRevoker records the clients whose grants it was asked to revoke
// and fails with failure when it is set.
type recordingRevoker struct {
	mu      sync.Mutex
	revoked []string
	failure error
}

func (r *recordingRevoker) Revoke(_ context.Context, clientId string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked = append(r.revoked, clientId)
	return r.failure
}

func (r *recordingRevoker) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.revoked)
}

func (s *recordingStore) UpdateClientRegistration(ctx context.Context, registration *models.ClientRegistration, expectedRevision int) (int, error) {
	s.mu.Lock()
	s.updates++
	update, hook := s.updates, s.onUpdate
	s.mu.Unlock()
	if hook != nil {
		if err := hook(update); err != nil {
			return 0, err
		}
	}
	return s.MemoryClientRegistrationStore.UpdateClientRegistration(ctx, registration, expectedRevision)
}

func (s *recordingStore) FindClientRegistration(ctx context.Context, clientId string) (*models.ClientRegistration, error) {
	s.mu.Lock()
	failure := s.findFailure
	s.mu.Unlock()
	if failure != nil {
		return nil, failure
	}
	return s.MemoryClientRegistrationStore.FindClientRegistration(ctx, clientId)
}

func (s *recordingStore) updateCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates
}

func (s *recordingStore) RegisterClient(ctx context.Context, registration *models.ClientRegistration) (int, error) {
	s.mu.Lock()
	s.attempts++
	s.ids = append(s.ids, registration.Client.ClientId)
	collide := s.collisions > 0
	if collide {
		s.collisions--
	}
	s.mu.Unlock()
	if collide {
		return 0, storage.ErrDuplicateHandle
	}
	return s.MemoryClientRegistrationStore.RegisterClient(ctx, registration)
}

// logBuffer collects the log output of a fixture.
type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

type fixture struct {
	store   *recordingStore
	revoker *recordingRevoker
	handler *handler
	logs    *logBuffer
}

type fixtureOptions struct {
	features  features
	validator validators.ClientConfigurationValidator
	admission Admission
	// collisions is how many registrations collide before one succeeds.
	collisions int
	// withoutRevoker leaves the grant revoker out of the services.
	withoutRevoker bool
	// publicClientCors turns Options.PublicClientCors on.
	publicClientCors bool
	// refusePrivateNetworkUris turns Options.RefusePrivateNetworkUris on.
	refusePrivateNetworkUris bool
	// validation is the host's validation options; nil leaves the default
	// ones.
	validation *config_options.ValidationOptions
}

func newFixture(t *testing.T, o fixtureOptions) *fixture {
	t.Helper()
	store := &recordingStore{MemoryClientRegistrationStore: storage_memory.NewMemoryClientRegistrationStore(), collisions: o.collisions}
	validator := o.validator
	if validator == nil {
		validator = validators_impl.NewClientConfigurationValidator(o.features)
	}
	admission := o.admission
	if admission == nil {
		admission = OpenRegistration()
	}
	logs := &logBuffer{}
	revoker := &recordingRevoker{}
	var grantRevoker di.ClientGrantRevoker = revoker
	if o.withoutRevoker {
		grantRevoker = nil
	}
	return &fixture{
		store:   store,
		revoker: revoker,
		logs:    logs,
		handler: newHandler(di.ClientRegistrationServices{
			Store:                      store,
			Validator:                  validator,
			HighSecurityProfileEnabled: o.features.highSecurityProfile,
			Clock:                      fixedClock{now: testNow},
			BaseUrl:                    testBaseUrl,
			Logger:                     slog.New(slog.NewTextHandler(logs, nil)),
			GrantRevoker:               grantRevoker,
			Validation:                 o.validation,
		}, Options{
			Admission:                admission,
			AllowedScopes:            []string{"openid", "profile", "api"},
			DefaultScopes:            []string{"api"},
			PublicClientCors:         o.publicClientCors,
			RefusePrivateNetworkUris: o.refusePrivateNetworkUris,
		}),
	}
}

type result struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (r result) field(name string) any { return r.body[name] }

func (f *fixture) send(t *testing.T, method, contentType, body string, header http.Header) result {
	t.Helper()
	return f.sendTo(t, method, "", contentType, body, header)
}

// sendTo sends a request to the endpoint with the client_id query
// parameter when clientId is not empty.
func (f *fixture) sendTo(t *testing.T, method, clientId, contentType, body string, header http.Header) result {
	t.Helper()
	target := testBaseUrl + "/connect/register"
	if clientId != "" {
		target += "?" + url.Values{"client_id": {clientId}}.Encode()
	}
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	recorder := httptest.NewRecorder()
	if err := f.handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	r := result{status: recorder.Code, header: recorder.Header(), raw: recorder.Body.String()}
	if strings.HasPrefix(recorder.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(recorder.Body.Bytes(), &r.body); err != nil {
			t.Fatalf("unmarshal %q: %v", recorder.Body.String(), err)
		}
	}
	return r
}

func (f *fixture) register(t *testing.T, body string) result {
	t.Helper()
	return f.send(t, http.MethodPost, "application/json", body, nil)
}

func (f *fixture) registration(t *testing.T, clientId string) *models.ClientRegistration {
	t.Helper()
	registration, err := f.store.FindClientRegistration(context.Background(), clientId)
	if err != nil {
		t.Fatalf("FindClientRegistration(%s): %v", clientId, err)
	}
	return registration
}

func requireCreated(t *testing.T, r result) {
	t.Helper()
	if r.status != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", r.status, r.raw)
	}
	for name, want := range map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store", "Pragma": "no-cache"} {
		if got := r.header.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

func requireRefused(t *testing.T, f *fixture, r result, code string) {
	t.Helper()
	if r.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", r.status, r.raw)
	}
	if r.field("error") != code {
		t.Fatalf("error = %v, want %s: %s", r.field("error"), code, r.raw)
	}
	if description, _ := r.field("error_description").(string); description == "" {
		t.Fatalf("no error_description: %s", r.raw)
	}
	if r.header.Get("Content-Type") != "application/json" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("error headers = %v", r.header)
	}
	requireNothingStored(t, f)
}

func requireNothingStored(t *testing.T, f *fixture) {
	t.Helper()
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	if f.store.attempts != 0 {
		t.Fatalf("the store was written %d times", f.store.attempts)
	}
}

func stringsOf(t *testing.T, value any) []string {
	t.Helper()
	values, ok := value.([]any)
	if !ok {
		t.Fatalf("%v is not an array", value)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value.(string))
	}
	return out
}

func TestRegistrationOfASecretClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})

	r := f.register(t, `{"redirect_uris":["https://app.example/cb"],"client_name":"A"}`)
	requireCreated(t, r)

	clientId, _ := r.field("client_id").(string)
	secret, _ := r.field("client_secret").(string)
	accessToken, _ := r.field("registration_access_token").(string)
	for name, value := range map[string]string{"client_id": clientId, "client_secret": secret, "registration_access_token": accessToken} {
		if len(value) != 43 {
			t.Fatalf("%s = %q, want 32 random bytes base64url encoded", name, value)
		}
	}
	if clientId == secret || secret == accessToken || clientId == accessToken {
		t.Fatal("issued values repeat")
	}
	if r.field("client_secret_expires_at") != float64(0) {
		t.Fatalf("client_secret_expires_at = %v, want 0", r.field("client_secret_expires_at"))
	}
	if r.field("client_id_issued_at") != float64(testNow.Unix()) {
		t.Fatalf("client_id_issued_at = %v, want %d", r.field("client_id_issued_at"), testNow.Unix())
	}
	wantUri := testBaseUrl + "/connect/register?client_id=" + url.QueryEscape(clientId)
	if r.field("registration_client_uri") != wantUri {
		t.Fatalf("registration_client_uri = %v, want %s", r.field("registration_client_uri"), wantUri)
	}
	if got := stringsOf(t, r.field("grant_types")); !slices.Equal(got, []string{"authorization_code"}) {
		t.Fatalf("grant_types = %v", got)
	}
	if got := stringsOf(t, r.field("response_types")); !slices.Equal(got, []string{"code"}) {
		t.Fatalf("response_types = %v", got)
	}
	if got := stringsOf(t, r.field("redirect_uris")); !slices.Equal(got, []string{"https://app.example/cb"}) {
		t.Fatalf("redirect_uris = %v", got)
	}
	for name, want := range map[string]any{
		"token_endpoint_auth_method":          "client_secret_basic",
		"client_name":                         "A",
		"scope":                               "api",
		"backchannel_logout_session_required": false,
		"dpop_bound_access_tokens":            false,
	} {
		if got := r.field(name); got != want {
			t.Fatalf("%s = %v, want %v", name, got, want)
		}
	}

	registration := f.registration(t, clientId)
	if registration.RegistrationAccessTokenDigest != RegistrationAccessTokenDigest(accessToken) {
		t.Fatal("the stored digest is not the digest of the issued registration access token")
	}
	if registration.RegistrationAccessTokenDigest == accessToken {
		t.Fatal("the registration access token is stored in the clear")
	}
	if !registration.RegistrationTime.Equal(testNow) {
		t.Fatalf("RegistrationTime = %v, want %v", registration.RegistrationTime, testNow)
	}
	client := registration.Client
	if len(client.ClientSecrets) != 1 || client.ClientSecrets[0].Value != utils.Sha256(secret) || client.ClientSecrets[0].Type != wicket.SecretTypesSharedSecret {
		t.Fatalf("stored secrets = %+v, want the SHA-256 of the issued secret", client.ClientSecrets)
	}
	if !client.Enabled || !client.RequireConsent || !client.RequireClientSecret || client.TokenEndpointAuthMethod != "" || client.BackChannelLogoutSessionRequired {
		t.Fatalf("stored client = %+v", client)
	}
	if !slices.Equal(client.AllowedScopes, []string{"api"}) || len(client.AllowedCorsOrigins) != 0 {
		t.Fatalf("scopes = %v, origins = %v", client.AllowedScopes, client.AllowedCorsOrigins)
	}
	// The response renders the stored client.
	for name, value := range clientMetadata(client) {
		got, _ := json.Marshal(r.field(name))
		want, _ := json.Marshal(value)
		if string(got) != string(want) {
			t.Fatalf("%s = %s in the response, %s rendered from the stored client", name, got, want)
		}
	}
}

func TestRegistrationOfAClientCredentialsClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})

	r := f.register(t, `{"grant_types":["client_credentials"]}`)
	requireCreated(t, r)
	if _, ok := r.body["response_types"]; ok {
		t.Fatalf("response_types = %v, want none", r.field("response_types"))
	}
	if _, ok := r.body["redirect_uris"]; ok {
		t.Fatal("redirect_uris echoed although none was registered")
	}
	if got := stringsOf(t, r.field("grant_types")); !slices.Equal(got, []string{"client_credentials"}) {
		t.Fatalf("grant_types = %v", got)
	}
	if secret, _ := r.field("client_secret").(string); secret == "" {
		t.Fatal("no client secret issued")
	}
}

func TestRegistrationOfAPublicClient(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		publicClientCors bool
		wantOrigins      []string
	}{
		"cross-origin origins off by default": {},
		"cross-origin origins turned on": {
			publicClientCors: true,
			wantOrigins:      []string{"https://spa.example", "http://localhost:8080"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{publicClientCors: tc.publicClientCors})

			r := f.register(t, `{"token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb","https://spa.example:443/other","http://localhost:8080/cb","https://spa.example/cb2","com.example.app:/cb"]}`)
			requireCreated(t, r)
			if _, ok := r.body["client_secret"]; ok {
				t.Fatal("a client secret was issued to a public client")
			}
			if _, ok := r.body["client_secret_expires_at"]; ok {
				t.Fatal("client_secret_expires_at without a secret")
			}
			if r.field("token_endpoint_auth_method") != "none" {
				t.Fatalf("token_endpoint_auth_method = %v", r.field("token_endpoint_auth_method"))
			}
			for _, member := range []string{"allowed_cors_origins", "require_consent"} {
				if _, ok := r.body[member]; ok {
					t.Fatalf("%s is echoed", member)
				}
			}
			client := f.registration(t, r.field("client_id").(string)).Client
			if client.RequireClientSecret || len(client.ClientSecrets) != 0 {
				t.Fatalf("RequireClientSecret = %v, secrets = %v", client.RequireClientSecret, client.ClientSecrets)
			}
			if !client.RequireConsent {
				t.Fatal("RequireConsent = false, want true")
			}
			if !slices.Equal(client.AllowedCorsOrigins, tc.wantOrigins) {
				t.Fatalf("AllowedCorsOrigins = %v, want %v", client.AllowedCorsOrigins, tc.wantOrigins)
			}
		})
	}
}

// A confidential client gets no cross-origin origin, whether or not public
// clients get theirs.
func TestRegistrationOfASecretClientWithPublicClientCors(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{publicClientCors: true})

	r := f.register(t, `{"redirect_uris":["https://app.example/cb"]}`)
	requireCreated(t, r)
	client := f.registration(t, r.field("client_id").(string)).Client
	if !client.RequireClientSecret || len(client.AllowedCorsOrigins) != 0 {
		t.Fatalf("RequireClientSecret = %v, AllowedCorsOrigins = %v", client.RequireClientSecret, client.AllowedCorsOrigins)
	}
	if !client.RequireConsent {
		t.Fatal("RequireConsent = false, want true")
	}
}

// The consent and cross-origin settings are not registrable metadata.
func TestRegistrationIgnoresConsentAndCorsMembers(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{publicClientCors: true})

	r := f.register(t, `{"token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb"],"require_consent":false,"allowed_cors_origins":["https://evil.example"]}`)
	requireCreated(t, r)
	client := f.registration(t, r.field("client_id").(string)).Client
	if !client.RequireConsent || !slices.Equal(client.AllowedCorsOrigins, []string{"https://spa.example"}) {
		t.Fatalf("RequireConsent = %v, AllowedCorsOrigins = %v", client.RequireConsent, client.AllowedCorsOrigins)
	}
}

// metadataCase is one registration of TestRegistrationMapsTheMetadata.
type metadataCase struct {
	features features
	body     string
	check    func(*testing.T, result, *models.Client)
}

// sanCase registers a tls_client_auth client by the subject alternative
// name member, and checks that the value lands in that member's field
// alone and is answered under the same member.
func sanCase(member, value string) metadataCase {
	return metadataCase{
		features: allFeatures,
		body:     `{"token_endpoint_auth_method":"tls_client_auth","` + member + `":"` + value + `","grant_types":["client_credentials"]}`,
		check: func(t *testing.T, r result, c *models.Client) {
			fields := map[string]string{
				"tls_client_auth_san_dns":   c.TlsClientAuthSanDns,
				"tls_client_auth_san_uri":   c.TlsClientAuthSanUri,
				"tls_client_auth_san_ip":    c.TlsClientAuthSanIp,
				"tls_client_auth_san_email": c.TlsClientAuthSanEmail,
			}
			for name, stored := range fields {
				want := ""
				if name == member {
					want = value
				}
				if stored != want {
					t.Fatalf("stored %s = %q, want %q", name, stored, want)
				}
				if answered, ok := r.body[name]; (want == "" && ok) || (want != "" && answered != want) {
					t.Fatalf("answered %s = %v, want %q", name, answered, want)
				}
			}
		},
	}
}

func TestRegistrationMapsTheMetadata(t *testing.T) {
	t.Parallel()

	tests := map[string]metadataCase{
		"private_key_jwt with keys and requirements": {
			features: allFeatures,
			body: `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},
				"token_endpoint_auth_signing_alg":"ES256","dpop_bound_access_tokens":true,"require_pushed_authorization_requests":true,
				"redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code","refresh_token"],"scope":"openid api",
				"client_uri":"https://app.example","logo_uri":"https://app.example/logo.png","client_name#ja-Jpan-JP":"ignored",
				"initiate_login_uri":"https://app.example/login","backchannel_logout_uri":"https://app.example/bcl","backchannel_logout_session_required":true}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if c.TokenEndpointAuthMethod != "private_key_jwt" || c.Jwks != `{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]}` || len(c.ClientSecrets) != 0 {
					t.Fatalf("authentication = %q, %q, %v", c.TokenEndpointAuthMethod, c.Jwks, c.ClientSecrets)
				}
				if _, ok := r.body["client_secret"]; ok {
					t.Fatal("a secret was issued to a private_key_jwt client")
				}
				if !slices.Equal(c.TokenEndpointAuthSigningAlgorithms, []string{"ES256"}) || !c.RequireDPoP || !c.RequirePushedAuthorizationRequests {
					t.Fatalf("client = %+v", c)
				}
				if !c.AllowOfflineAccess || !slices.Equal(c.AllowedGrantTypes(), []string{"authorization_code"}) || !slices.Equal(c.AllowedScopes, []string{"openid", "api"}) {
					t.Fatalf("grants = %v, offline = %v, scopes = %v", c.AllowedGrantTypes(), c.AllowOfflineAccess, c.AllowedScopes)
				}
				if c.ClientUri != "https://app.example" || c.LogoUri != "https://app.example/logo.png" || c.ClientName != "" {
					t.Fatalf("names = %q %q %q", c.ClientUri, c.LogoUri, c.ClientName)
				}
				if c.InitiateLoginUri != "https://app.example/login" || c.BackChannelLogoutUri != "https://app.example/bcl" || !c.BackChannelLogoutSessionRequired {
					t.Fatalf("login and logout = %q %q %v", c.InitiateLoginUri, c.BackChannelLogoutUri, c.BackChannelLogoutSessionRequired)
				}
				if got := stringsOf(t, r.field("grant_types")); !slices.Equal(got, []string{"authorization_code", "refresh_token"}) {
					t.Fatalf("grant_types = %v", got)
				}
				jwks, _ := json.Marshal(r.field("jwks"))
				if string(jwks) != `{"keys":[{"crv":"P-256","kty":"EC","x":"a","y":"b"}]}` {
					t.Fatalf("jwks = %s", jwks)
				}
				for name, want := range map[string]any{
					"token_endpoint_auth_method":            "private_key_jwt",
					"token_endpoint_auth_signing_alg":       "ES256",
					"dpop_bound_access_tokens":              true,
					"require_pushed_authorization_requests": true,
					"scope":                                 "openid api",
					"initiate_login_uri":                    "https://app.example/login",
					"backchannel_logout_uri":                "https://app.example/bcl",
					"backchannel_logout_session_required":   true,
				} {
					if got := r.field(name); got != want {
						t.Fatalf("%s = %v, want %v", name, got, want)
					}
				}
			},
		},
		"tls_client_auth with a subject": {
			features: allFeatures,
			body: `{"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"CN=app","tls_client_certificate_bound_access_tokens":true,
				"grant_types":["client_credentials"],"jwks_uri":"https://app.example/jwks"}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if c.TokenEndpointAuthMethod != "tls_client_auth" || c.TlsClientAuthSubjectDn != "CN=app" || !c.TlsClientCertificateBoundAccessTokens || c.JwksUri != "https://app.example/jwks" {
					t.Fatalf("client = %+v", c)
				}
				if r.field("tls_client_auth_subject_dn") != "CN=app" || r.field("tls_client_certificate_bound_access_tokens") != true || r.field("jwks_uri") != "https://app.example/jwks" {
					t.Fatalf("response = %v", r.body)
				}
			},
		},
		"tls_client_auth with a dns san":    sanCase("tls_client_auth_san_dns", "app.example"),
		"tls_client_auth with a uri san":    sanCase("tls_client_auth_san_uri", "https://app.example/id"),
		"tls_client_auth with an ip san":    sanCase("tls_client_auth_san_ip", "192.0.2.7"),
		"tls_client_auth with an email san": sanCase("tls_client_auth_san_email", "app@example.com"),
		"self_signed_tls_client_auth with keys": {
			features: allFeatures,
			body:     `{"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":{"keys":[{"kty":"EC"}]},"grant_types":["client_credentials"]}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if c.TokenEndpointAuthMethod != "self_signed_tls_client_auth" || r.field("token_endpoint_auth_method") != "self_signed_tls_client_auth" {
					t.Fatalf("method = %q, answered %v", c.TokenEndpointAuthMethod, r.field("token_endpoint_auth_method"))
				}
				if _, ok := r.body["client_secret"]; ok || len(c.ClientSecrets) != 0 {
					t.Fatalf("a secret was issued: %v", c.ClientSecrets)
				}
				if c.Jwks != `{"keys":[{"kty":"EC"}]}` {
					t.Fatalf("Jwks = %q", c.Jwks)
				}
			},
		},
		"client_secret_post is answered as client_secret_basic": {
			body: `{"token_endpoint_auth_method":"client_secret_post","grant_types":["client_credentials"],"scope":""}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if r.field("token_endpoint_auth_method") != "client_secret_basic" || len(c.ClientSecrets) != 1 {
					t.Fatalf("method = %v, secrets = %v", r.field("token_endpoint_auth_method"), c.ClientSecrets)
				}
				if _, ok := r.body["scope"]; ok || len(c.AllowedScopes) != 0 {
					t.Fatalf("an empty scope registered %v", c.AllowedScopes)
				}
			},
		},
		"unknown members are ignored": {
			body: `{"x_foo":1,"tos_uri":"https://app.example/tos","redirect_uris":["https://app.example/cb"],"logo_uri":null}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if _, ok := r.body["x_foo"]; ok {
					t.Fatal("an unknown member is echoed")
				}
			},
		},
		"explicit consistent response types": {
			body: `{"redirect_uris":["https://app.example/cb"],"response_types":["code"],"grant_types":["authorization_code","client_credentials"]}`,
			check: func(t *testing.T, r result, c *models.Client) {
				if !slices.Equal(c.AllowedGrantTypes(), []string{"authorization_code", "client_credentials"}) {
					t.Fatalf("grants = %v", c.AllowedGrantTypes())
				}
			},
		},
		"media type parameters are ignored": {
			body:  `{"grant_types":["client_credentials"]}`,
			check: func(*testing.T, result, *models.Client) {},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: tc.features})
			r := f.send(t, http.MethodPost, "application/json; charset=utf-8", tc.body, nil)
			requireCreated(t, r)
			client := f.registration(t, r.field("client_id").(string)).Client
			// Every registered client requires consent, whatever it
			// authenticates with.
			if !client.RequireConsent {
				t.Fatal("RequireConsent = false, want true")
			}
			tc.check(t, r, client)
		})
	}
}

func TestRegistrationUnderTheHighSecurityProfile(t *testing.T) {
	t.Parallel()
	compliant := `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[]},"dpop_bound_access_tokens":true,
		"require_pushed_authorization_requests":true,"redirect_uris":["https://app.example/cb"]}`
	profile := allFeatures
	profile.highSecurityProfile = true

	t.Run("compliant metadata is registered", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: profile})
		r := f.register(t, compliant)
		requireCreated(t, r)
		client := f.registration(t, r.field("client_id").(string)).Client
		if conflicts := validators_impl.HighSecurityProfileConflicts(client); len(conflicts) != 0 {
			t.Fatalf("the registered client conflicts with the profile: %v", conflicts)
		}
		if client.AuthorizationCodeLifetime != validators_impl.HighSecurityProfileMaxAuthorizationCodeLifetime {
			t.Fatalf("AuthorizationCodeLifetime = %d", client.AuthorizationCodeLifetime)
		}
	})
	t.Run("without the profile the server defaults stay", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: allFeatures})
		r := f.register(t, compliant)
		requireCreated(t, r)
		if lifetime := f.registration(t, r.field("client_id").(string)).Client.AuthorizationCodeLifetime; lifetime != models.NewClient().AuthorizationCodeLifetime {
			t.Fatalf("AuthorizationCodeLifetime = %d", lifetime)
		}
	})
	conflicting := map[string]string{
		"secret client":  `{"token_endpoint_auth_method":"client_secret_basic","dpop_bound_access_tokens":true,"redirect_uris":["https://app.example/cb"]}`,
		"no sender lock": `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[]},"redirect_uris":["https://app.example/cb"]}`,
		"http redirect":  `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[]},"dpop_bound_access_tokens":true,"redirect_uris":["http://app.example/cb"]}`,
	}
	for name, body := range conflicting {
		t.Run("conflict refused by the shared validator: "+name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: profile})
			requireRefused(t, f, f.register(t, body), "invalid_client_metadata")
		})
		t.Run("conflict refused with a replaced validator: "+name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: profile, validator: permissiveValidator{}})
			r := f.register(t, body)
			requireRefused(t, f, r, "invalid_client_metadata")
			if description, _ := r.field("error_description").(string); !strings.Contains(description, "high security profile") {
				t.Fatalf("error_description = %q", description)
			}
		})
	}
}

func TestRegistrationRefusesInvalidMetadata(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		features features
		body     string
		code     string
	}{
		"relative redirect uri":                      {body: `{"redirect_uris":["/cb"]}`, code: "invalid_redirect_uri"},
		"redirect uri with a fragment":               {body: `{"redirect_uris":["https://app.example/cb#x"]}`, code: "invalid_redirect_uri"},
		"javascript redirect uri":                    {body: `{"redirect_uris":["JavaScript:alert(1)"]}`, code: "invalid_redirect_uri"},
		"data redirect uri":                          {body: `{"redirect_uris":["data:text/html,x"]}`, code: "invalid_redirect_uri"},
		"redirect uri with an empty fragment":        {body: `{"redirect_uris":["https://app.example/cb#"]}`, code: "invalid_redirect_uri"},
		"redirect uris not an array":                 {body: `{"redirect_uris":"https://app.example/cb"}`, code: "invalid_redirect_uri"},
		"missing redirect uris":                      {body: `{"grant_types":["authorization_code"]}`, code: "invalid_redirect_uri"},
		"missing redirect uris, default grant":       {body: `{"client_name":"A"}`, code: "invalid_redirect_uri"},
		"password grant":                             {body: `{"grant_types":["password"]}`, code: "invalid_client_metadata"},
		"implicit grant":                             {body: `{"grant_types":["implicit"],"redirect_uris":["https://app.example/cb"]}`, code: "invalid_client_metadata"},
		"empty grant types":                          {body: `{"grant_types":[]}`, code: "invalid_client_metadata"},
		"token response type":                        {body: `{"response_types":["token"],"redirect_uris":["https://app.example/cb"]}`, code: "invalid_client_metadata"},
		"code without the authorization code grant":  {body: `{"response_types":["code"],"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"authorization code grant without code":      {body: `{"response_types":[],"redirect_uris":["https://app.example/cb"]}`, code: "invalid_client_metadata"},
		"unsupported authentication method":          {body: `{"token_endpoint_auth_method":"client_secret_jwt","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"dpop not enabled":                           {body: `{"dpop_bound_access_tokens":true,"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"pushed authorization not enabled":           {body: `{"require_pushed_authorization_requests":true,"redirect_uris":["https://app.example/cb"]}`, code: "invalid_client_metadata"},
		"private_key_jwt not enabled":                {body: `{"token_endpoint_auth_method":"private_key_jwt","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"tls_client_auth not enabled":                {body: `{"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"CN=a","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"tls_client_auth without a subject":          {features: allFeatures, body: `{"token_endpoint_auth_method":"tls_client_auth","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"initiate_login_uri not https":               {body: `{"initiate_login_uri":"http://app.example/login","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"signing alg without private_key_jwt":        {features: allFeatures, body: `{"token_endpoint_auth_signing_alg":"ES256","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"jwks and jwks_uri":                          {features: allFeatures, body: `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[]},"jwks_uri":"https://app.example/jwks","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"jwks not an object":                         {body: `{"jwks":"keys","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"software statement":                         {body: `{"software_statement":"eyJhbGciOiJub25lIn0.e30.","redirect_uris":["https://app.example/cb"]}`, code: "unapproved_software_statement"},
		"scope not allowed":                          {body: `{"scope":"api admin","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"client_name not a string":                   {body: `{"client_name":1,"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"flag not a boolean":                         {body: `{"dpop_bound_access_tokens":"true","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"body is an array":                           {body: `[{"grant_types":["client_credentials"]}]`, code: "invalid_client_metadata"},
		"body is null":                               {body: `null`, code: "invalid_client_metadata"},
		"body is not json":                           {body: `grant_types=client_credentials`, code: "invalid_client_metadata"},
		"body is empty":                              {body: ``, code: "invalid_client_metadata"},
		"body holds two objects":                     {body: `{} {}`, code: "invalid_client_metadata"},
		"body with a trailing brace":                 {body: `{"grant_types":["client_credentials"]}}`, code: "invalid_client_metadata"},
		"body with a trailing bracket":               {body: `{"grant_types":["client_credentials"]}]`, code: "invalid_client_metadata"},
		"public client with bound tokens":            {features: allFeatures, body: `{"token_endpoint_auth_method":"none","tls_client_certificate_bound_access_tokens":true,"redirect_uris":["https://app.example/cb"]}`, code: "invalid_client_metadata"},
		"grant types entry not a string":             {body: `{"grant_types":[1]}`, code: "invalid_client_metadata"},
		"token_endpoint_auth_method not a string":    {body: `{"token_endpoint_auth_method":true}`, code: "invalid_client_metadata"},
		"token_endpoint_auth_signing_alg not string": {features: allFeatures, body: `{"token_endpoint_auth_signing_alg":["ES256"],"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: tc.features})
			requireRefused(t, f, f.register(t, tc.body), tc.code)
		})
	}
}

func TestRegistrationAdmission(t *testing.T) {
	t.Parallel()
	body := `{"grant_types":["client_credentials"]}`
	bearer := func(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }

	var mu sync.Mutex
	var seen []string
	verify := func(_ context.Context, token string) (bool, error) {
		mu.Lock()
		seen = append(seen, token)
		mu.Unlock()
		switch token {
		case "good":
			return true, nil
		case "broken":
			return false, errors.New("token service down")
		}
		return false, nil
	}

	tests := map[string]struct {
		admission Admission
		header    http.Header
		status    int
		challenge string
	}{
		"open registration without a token":  {admission: OpenRegistration(), status: http.StatusCreated},
		"open registration with a token":     {admission: OpenRegistration(), header: bearer("anything"), status: http.StatusCreated},
		"token required, none presented":     {admission: RequireInitialAccessToken(verify), status: http.StatusUnauthorized, challenge: "Bearer"},
		"token required, other scheme":       {admission: RequireInitialAccessToken(verify), header: http.Header{"Authorization": {"Basic Z29vZDo="}}, status: http.StatusUnauthorized, challenge: "Bearer"},
		"token required, invalid token":      {admission: RequireInitialAccessToken(verify), header: bearer("bad"), status: http.StatusUnauthorized, challenge: `Bearer error="invalid_token"`},
		"token required, valid token":        {admission: RequireInitialAccessToken(verify), header: bearer("good"), status: http.StatusCreated},
		"token required, scheme in any case": {admission: RequireInitialAccessToken(verify), header: http.Header{"Authorization": {"bearer good"}}, status: http.StatusCreated},
		"token required, policy error":       {admission: RequireInitialAccessToken(verify), header: bearer("broken"), status: http.StatusInternalServerError},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{admission: tc.admission})
			r := f.send(t, http.MethodPost, "application/json", body, tc.header)
			if r.status != tc.status {
				t.Fatalf("status = %d, want %d: %s", r.status, tc.status, r.raw)
			}
			if got := r.header.Get("WWW-Authenticate"); got != tc.challenge {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.challenge)
			}
			if tc.status != http.StatusCreated {
				requireNothingStored(t, f)
			}
			if tc.status == http.StatusInternalServerError {
				if strings.Contains(r.raw, "token service down") {
					t.Fatal("the server error discloses the failure")
				}
				if logs := f.logs.String(); !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "token service down") {
					t.Fatalf("the policy error was not logged: %s", logs)
				}
			}
		})
	}

	t.Run("no token never reaches verify", func(t *testing.T) {
		admitted, err := RequireInitialAccessToken(func(context.Context, string) (bool, error) {
			t.Fatal("verify called without a token")
			return true, nil
		}).Admit(context.Background(), "")
		if admitted || err != nil {
			t.Fatalf("Admit = %v, %v", admitted, err)
		}
	})
	t.Run("nil verify panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		RequireInitialAccessToken(nil)
	})
}

func TestRegistrationRetriesClientIdentifierCollisions(t *testing.T) {
	t.Parallel()

	t.Run("a fresh identifier after a collision", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{collisions: 2})
		r := f.register(t, `{"grant_types":["client_credentials"]}`)
		requireCreated(t, r)
		if f.store.attempts != 3 {
			t.Fatalf("attempts = %d, want 3", f.store.attempts)
		}
		if f.store.ids[0] == f.store.ids[1] || f.store.ids[1] == f.store.ids[2] || f.store.ids[2] != r.field("client_id") {
			t.Fatalf("identifiers = %v, answered %v", f.store.ids, r.field("client_id"))
		}
		if !strings.Contains(r.field("registration_client_uri").(string), url.QueryEscape(f.store.ids[2])) {
			t.Fatal("registration_client_uri names a collided identifier")
		}
	})
	t.Run("three collisions fail", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{collisions: 3})
		r := f.register(t, `{"grant_types":["client_credentials"]}`)
		if r.status != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", r.status)
		}
		if f.store.attempts != 3 {
			t.Fatalf("attempts = %d, want 3", f.store.attempts)
		}
		if r.raw != serverErrorBody {
			t.Fatalf("body = %q", r.raw)
		}
		logs := f.logs.String()
		if strings.Count(logs, "level=WARN") != 3 || !strings.Contains(logs, "level=ERROR") {
			t.Fatalf("collisions and the failure were not logged: %s", logs)
		}
	})
}

func TestRegistrationEndpointMethodsAndMediaTypes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		method      string
		clientId    string
		contentType string
		status      int
		allow       string
	}{
		"GET":                      {method: http.MethodGet, status: http.StatusMethodNotAllowed, allow: "POST"},
		"PUT":                      {method: http.MethodPut, contentType: "application/json", status: http.StatusMethodNotAllowed, allow: "POST"},
		"DELETE":                   {method: http.MethodDelete, status: http.StatusMethodNotAllowed, allow: "POST"},
		"DELETE with a client":     {method: http.MethodDelete, clientId: "c", status: http.StatusUnauthorized},
		"PATCH with a client":      {method: http.MethodPatch, clientId: "c", contentType: "application/json", status: http.StatusMethodNotAllowed, allow: "GET, PUT, DELETE"},
		"PUT text/plain":           {method: http.MethodPut, clientId: "c", contentType: "text/plain", status: http.StatusUnsupportedMediaType},
		"PUT without content type": {method: http.MethodPut, clientId: "c", status: http.StatusUnsupportedMediaType},
		"POST with a client":       {method: http.MethodPost, clientId: "c", contentType: "application/json", status: http.StatusCreated},
		"text/plain":               {method: http.MethodPost, contentType: "text/plain", status: http.StatusUnsupportedMediaType},
		"form":                     {method: http.MethodPost, contentType: "application/x-www-form-urlencoded", status: http.StatusUnsupportedMediaType},
		"no content type":          {method: http.MethodPost, status: http.StatusUnsupportedMediaType},
		"json with a parameter":    {method: http.MethodPost, contentType: "application/json;charset=UTF-8", status: http.StatusCreated},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{})
			r := f.sendTo(t, tc.method, tc.clientId, tc.contentType, `{"grant_types":["client_credentials"]}`, nil)
			if r.status != tc.status {
				t.Fatalf("status = %d, want %d", r.status, tc.status)
			}
			if r.header.Get("Allow") != tc.allow {
				t.Fatalf("Allow = %q, want %q", r.header.Get("Allow"), tc.allow)
			}
			if tc.status != http.StatusCreated {
				requireNothingStored(t, f)
				if f.store.updateCount() != 0 || f.store.removalCount() != 0 || len(f.revoker.calls()) != 0 {
					t.Fatal("the store was updated")
				}
			} else if r.field("client_id") == tc.clientId {
				t.Fatal("a registration took the client identifier of its query")
			}
		})
	}
}

// recordingValidator accepts every client and records what it saw.
type recordingValidator struct {
	mu   sync.Mutex
	seen []*models.Client
}

func (v *recordingValidator) Validate(context *validators_contexts.ClientConfigurationValidationContext) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.seen = append(v.seen, context.Client)
}

// The validator sees the client as every read path will: with its client
// identifier and its hashed secret.
func TestRegistrationValidatesTheClientAsStored(t *testing.T) {
	t.Parallel()
	validator := &recordingValidator{}
	f := newFixture(t, fixtureOptions{validator: validator})
	r := f.register(t, `{"grant_types":["client_credentials"]}`)
	requireCreated(t, r)
	if len(validator.seen) != 1 {
		t.Fatalf("validated %d times", len(validator.seen))
	}
	seen := validator.seen[0]
	if seen.ClientId != r.field("client_id") || len(seen.ClientSecrets) != 1 || seen.ClientSecrets[0].Value != utils.Sha256(r.field("client_secret").(string)) {
		t.Fatalf("validated client = %+v", seen)
	}
}

func TestRegistrationRefusesAnOversizedBody(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	body := `{"grant_types":["client_credentials"],"client_name":"` + strings.Repeat("a", maxRequestBodyBytes) + `"}`
	r := f.register(t, body)
	if r.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", r.status)
	}
	requireNothingStored(t, f)
}

func TestRegistrationAccessTokenDigest(t *testing.T) {
	t.Parallel()
	// SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
	if got := RegistrationAccessTokenDigest("abc"); got != "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0" {
		t.Fatalf("digest = %q", got)
	}
}

func TestRedirectOrigins(t *testing.T) {
	t.Parallel()
	got := redirectOrigins([]string{
		"HTTPS://App.Example/cb",
		"https://app.example:443/x",
		"https://app.example:8443/x",
		"http://127.0.0.1:80/cb",
		"http://[::1]:8080/cb",
		"http://[::1]/cb",
		"com.example.app:/cb",
		"urn:ietf:wg:oauth:2.0:oob",
	})
	want := []string{"https://app.example", "https://app.example:8443", "http://127.0.0.1", "http://[::1]:8080", "http://[::1]"}
	if !slices.Equal(got, want) {
		t.Fatalf("origins = %v, want %v", got, want)
	}
}

// requireUpdateRefused checks that an update was refused with code and left
// the registration before it as it was.
func requireUpdateRefused(t *testing.T, f *fixture, r result, code string, before *models.ClientRegistration) {
	t.Helper()
	if r.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", r.status, r.raw)
	}
	if r.field("error") != code {
		t.Fatalf("error = %v, want %s: %s", r.field("error"), code, r.raw)
	}
	requireUnchanged(t, f, before)
}

// redirectUriUpdate is the body of an update of the client clientId to the
// redirection URI uri.
func redirectUriUpdate(clientId, uri string) string {
	return `{"client_id":"` + clientId + `","redirect_uris":["` + uri + `"]}`
}

const (
	// customSchemeRedirectUri uses a private-use scheme the default
	// options accept.
	customSchemeRedirectUri = "com.example.app:/cb"
	// ftpRedirectUri uses a scheme the default options refuse.
	ftpRedirectUri = "ftp://files.example/cb"
	// httpsClientMetadata registers a client with a redirection URI every
	// option set accepts.
	httpsClientMetadata = `{"redirect_uris":["https://app.example/cb"]}`
)

func TestRedirectUriSchemesFollowTheHostValidationOptions(t *testing.T) {
	t.Parallel()

	added := &config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{"com.example."}}
	replaced := &config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{"javascript:"}}
	cleared := &config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{}}

	t.Run("default options: a refused scheme is refused", func(t *testing.T) {
		t.Parallel()
		for _, uri := range []string{"data:text/html,x", ftpRedirectUri} {
			f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			requireRefused(t, f, f.register(t, `{"redirect_uris":["`+uri+`"]}`), "invalid_redirect_uri")

			f = newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriUpdate(c.clientId, uri)), "invalid_redirect_uri", before)
		}
	})
	t.Run("default options: a private-use scheme is accepted", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		requireCreated(t, f.register(t, `{"redirect_uris":["`+customSchemeRedirectUri+`"]}`))

		c := f.registerClient(t, httpsClientMetadata)
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), redirectUriUpdate(c.clientId, customSchemeRedirectUri)))
	})

	t.Run("an added prefix is refused, without regard to case", func(t *testing.T) {
		t.Parallel()
		for _, uri := range []string{customSchemeRedirectUri, "COM.Example.App:/cb"} {
			f := newFixture(t, fixtureOptions{validation: added})
			requireRefused(t, f, f.register(t, `{"redirect_uris":["`+uri+`"]}`), "invalid_redirect_uri")

			f = newFixture(t, fixtureOptions{validation: added})
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriUpdate(c.clientId, uri)), "invalid_redirect_uri", before)
		}
	})

	t.Run("a replaced list accepts a scheme the default options refuse", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{validation: replaced, validator: permissiveValidator{}})
		r := f.register(t, `{"redirect_uris":["`+ftpRedirectUri+`"]}`)
		requireCreated(t, r)
		if got := stringsOf(t, r.field("redirect_uris")); !slices.Equal(got, []string{ftpRedirectUri}) {
			t.Fatalf("redirect_uris = %v", got)
		}

		c := f.registerClient(t, httpsClientMetadata)
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), redirectUriUpdate(c.clientId, ftpRedirectUri)))
		if got := f.registration(t, c.clientId).Client.RedirectUris; !slices.Equal(got, []string{ftpRedirectUri}) {
			t.Fatalf("stored redirect URIs = %v", got)
		}

		f = newFixture(t, fixtureOptions{validation: replaced, validator: permissiveValidator{}})
		requireRefused(t, f, f.register(t, `{"redirect_uris":["javascript:alert(1)"]}`), "invalid_redirect_uri")
	})

	t.Run("an empty list falls back to the default options", func(t *testing.T) {
		t.Parallel()
		for _, uri := range []string{"data:text/html,x", ftpRedirectUri} {
			f := newFixture(t, fixtureOptions{validation: cleared, validator: permissiveValidator{}})
			requireRefused(t, f, f.register(t, `{"redirect_uris":["`+uri+`"]}`), "invalid_redirect_uri")

			f = newFixture(t, fixtureOptions{validation: cleared, validator: permissiveValidator{}})
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriUpdate(c.clientId, uri)), "invalid_redirect_uri", before)
		}

		f := newFixture(t, fixtureOptions{validation: cleared})
		requireCreated(t, f.register(t, `{"redirect_uris":["`+customSchemeRedirectUri+`"]}`))
	})

	t.Run("a list of empty prefixes only falls back to the default options", func(t *testing.T) {
		t.Parallel()
		blank := &config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{""}}
		f := newFixture(t, fixtureOptions{validation: blank, validator: permissiveValidator{}})
		requireRefused(t, f, f.register(t, `{"redirect_uris":["data:text/html,x"]}`), "invalid_redirect_uri")

		f = newFixture(t, fixtureOptions{validation: blank, validator: permissiveValidator{}})
		r := f.register(t, memberMetadata(t, "", memberLogoUri, "javascript:alert(1)"))
		requireMemberRefused(t, r, memberLogoUri)
		requireRefused(t, f, r, "invalid_client_metadata")
	})
}

// displayedUriMembers are the members a consent page may render or the
// server may call, whose scheme the prefix list refuses whatever
// RefusePrivateNetworkUris says.
var displayedUriMembers = []struct {
	name   string
	stored func(*models.Client) string
}{
	{memberClientUri, func(c *models.Client) string { return c.ClientUri }},
	{memberLogoUri, func(c *models.Client) string { return c.LogoUri }},
	{memberBackchannelLogoutUri, func(c *models.Client) string { return c.BackChannelLogoutUri }},
}

// memberMetadata is metadata with an https redirection URI, and with member
// set to value unless member is empty; clientId, unless empty, makes it an
// update body.
func memberMetadata(t *testing.T, clientId, member, value string) string {
	t.Helper()
	metadata := map[string]any{"redirect_uris": []string{"https://app.example/cb"}}
	if member != "" {
		metadata[member] = value
	}
	if clientId != "" {
		metadata["client_id"] = clientId
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// requireMemberRefused checks that r is a 400 invalid_client_metadata whose
// description starts with member and a space.
func requireMemberRefused(t *testing.T, r result, member string) {
	t.Helper()
	if r.status != http.StatusBadRequest || r.field("error") != "invalid_client_metadata" {
		t.Fatalf("status = %d, error = %v, want 400 invalid_client_metadata: %s", r.status, r.field("error"), r.raw)
	}
	if description, _ := r.field("error_description").(string); !strings.HasPrefix(description, member+" ") {
		t.Fatalf("error_description = %q, want it to start with %q", description, member+" ")
	}
}

func TestDisplayedUriSchemesAreRefused(t *testing.T) {
	t.Parallel()

	refused := []string{
		"javascript:alert(1)",
		"JavaScript:alert(1)",
		"data:text/html,x",
		"DATA:text/html,x",
		" javascript:x",
		"\x00javascript:x",
		"java\tscript:x",
		"jav\na\rscript:x",
		"file:///etc/passwd",
	}
	for _, member := range displayedUriMembers {
		t.Run(member.name, func(t *testing.T) {
			t.Parallel()
			for _, value := range refused {
				f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
				r := f.register(t, memberMetadata(t, "", member.name, value))
				requireMemberRefused(t, r, member.name)
				requireRefused(t, f, r, "invalid_client_metadata")

				f = newFixture(t, fixtureOptions{validator: permissiveValidator{}})
				c := f.registerClient(t, memberMetadata(t, "", "", ""))
				before := f.registration(t, c.clientId)
				u := f.update(t, c.clientId, bearer(c.token), memberMetadata(t, c.clientId, member.name, value))
				requireMemberRefused(t, u, member.name)
				requireUpdateRefused(t, f, u, "invalid_client_metadata", before)
			}

			for _, value := range []string{"https://app.example/x", "http://app.example/x"} {
				f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
				requireCreated(t, f.register(t, memberMetadata(t, "", member.name, value)))

				c := f.registerClient(t, memberMetadata(t, "", "", ""))
				requireInformation(t, f.update(t, c.clientId, bearer(c.token), memberMetadata(t, c.clientId, member.name, value)))
				if got := member.stored(f.registration(t, c.clientId).Client); got != value {
					t.Fatalf("stored %s = %q, want %q", member.name, got, value)
				}
			}

			added := &config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{"com.example."}}
			f := newFixture(t, fixtureOptions{validation: added, validator: permissiveValidator{}})
			requireMemberRefused(t, f.register(t, memberMetadata(t, "", member.name, "COM.example.app:/x")), member.name)
			c := f.registerClient(t, memberMetadata(t, "", "", ""))
			before := f.registration(t, c.clientId)
			u := f.update(t, c.clientId, bearer(c.token), memberMetadata(t, c.clientId, member.name, "com.example.app:/x"))
			requireMemberRefused(t, u, member.name)
			requireUpdateRefused(t, f, u, "invalid_client_metadata", before)
		})
	}
}

func TestSchemeCheckRunsBeforeThePrivateNetworkCheck(t *testing.T) {
	t.Parallel()

	f := newFixture(t, fixtureOptions{validator: permissiveValidator{}, refusePrivateNetworkUris: true})
	r := f.register(t, memberMetadata(t, "", memberLogoUri, "javascript:alert(1)"))
	requireRefused(t, f, r, "invalid_client_metadata")
	if description := r.field("error_description"); description != "logo_uri uses a refused scheme" {
		t.Fatalf("error_description = %v, want the scheme refusal", description)
	}
}

func TestHasRefusedPrefix(t *testing.T) {
	t.Parallel()

	defaults := config_options.NewValidationOptions().InvalidRedirectUriPrefixes
	for _, value := range []string{
		"https://app.example/cb",
		"http://127.0.0.1:8080/cb",
		"http://localhost/cb",
		"com.example.app:/cb",
		"",
	} {
		if hasRefusedPrefix(value, defaults) {
			t.Errorf("hasRefusedPrefix(%q, defaults) = true, want false", value)
		}
	}
	for _, value := range []string{
		"javascript:x",
		"JAVASCRIPT:x",
		" \t javascript:x \n",
		"\x01data:x",
		"java\tscript:x",
		"ja\nva\rscript:x",
		"Data:x",
		"ftp://files.example/",
	} {
		if !hasRefusedPrefix(value, defaults) {
			t.Errorf("hasRefusedPrefix(%q, defaults) = false, want true", value)
		}
	}
	if hasRefusedPrefix("javascript:x", []string{"", ""}) {
		t.Error("an empty prefix matched")
	}
	if !hasRefusedPrefix("javascript:x", []string{"", "javascript:"}) {
		t.Error("a prefix after an empty one did not match")
	}
	if hasRefusedPrefix("javascript:x", nil) {
		t.Error("no prefix matched")
	}
}
