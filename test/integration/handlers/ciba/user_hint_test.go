// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	hintUser      = "user-7f3c"
	hintRedirect  = "https://client.example/callback"
	hintLoginHint = "login_hint"
	hintIdToken   = "id_token_hint"
	hintToken     = "login_hint_token"
	// unknownUser and expiredHint are CIBA Core section 13 error codes.
	unknownUser = "unknown_user_id"
	expiredHint = "expired_login_hint_token"
)

var hintNames = []string{hintLoginHint, hintIdToken, hintToken}

// concurrentLog collects log output written by the server.
type concurrentLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *concurrentLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *concurrentLog) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	text := l.buf.String()
	l.buf.Reset()
	return text
}

// userDirectory knows every user but the disabled ones and notes who was
// asked about.
type userDirectory struct {
	services.ProfileService

	mu       sync.Mutex
	disabled map[string]bool
	asked    []string
}

func (d *userDirectory) IsActive(ctx *models_contexts.IsActiveContext) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sub, _ := ctx.Subject.FindFirst(wicket.JwtClaimTypesSubject).Value.(string)
	if ctx.Caller == wicket.ProfileIsActiveCallersBackchannelAuthenticationValidation {
		d.asked = append(d.asked, sub)
	}
	ctx.IsActive = !d.disabled[sub]
}

func (d *userDirectory) disable(subject string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.disabled[subject] = true
}

func (d *userDirectory) takeAsked() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	asked := d.asked
	d.asked = nil
	return asked
}

// recordingRequestStore counts the requests written to it.
type recordingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	stored atomic.Int64
}

func (s *recordingRequestStore) StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest) error {
	s.stored.Add(1)
	return s.BackchannelAuthenticationRequestStore.StoreBackchannelAuthenticationRequest(ctx, requestID, data)
}

// hintFixture is a server whose clients may sign users in and start CIBA
// requests. Without a user validator the default one serves.
type hintFixture struct {
	*integration_common.WicketPipeline
	t        *testing.T
	requests *recordingRequestStore
	users    *userDirectory
	logs     *concurrentLog
	issuer   string
}

type hintSetup struct {
	users     validators.BackchannelAuthenticationUserValidator
	configure func(*integration_common.WicketPipeline)
}

func newHintFixture(t *testing.T, s hintSetup) *hintFixture {
	t.Helper()
	f := &hintFixture{
		WicketPipeline: integration_common.NewWicketPipeline(),
		t:              t,
		requests:       &recordingRequestStore{BackchannelAuthenticationRequestStore: storage_memory.NewMemoryBackchannelAuthenticationRequestStore()},
		logs:           &concurrentLog{},
	}
	f.BackchannelAuthenticationUserValidator = s.users
	for _, id := range []string{"client1", "client2"} {
		client := storage_models.NewClient()
		client.ClientId = id
		require.NoError(t, client.SetAllowedGrantTypes([]string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeBackchannelAuthentication}))
		secret := storage_models.NewSecret()
		secret.Value = utils.Sha256("secret")
		client.ClientSecrets = []*storage_models.Secret{secret}
		client.AllowedScopes = []string{"openid", "scope1"}
		client.AllowOfflineAccess = true
		client.RedirectUris = []string{hintRedirect}
		client.RequirePkce = false
		client.RequireConsent = false
		f.Clients = append(f.Clients, client)
	}
	user := test.NewTestUser()
	user.SubjectId = hintUser
	user.Username = "bob"
	f.Users = append(f.Users, user)
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId())
	scope := storage_models.NewApiScope()
	scope.Name = "scope1"
	f.ApiScopes = append(f.ApiScopes, scope)
	cfg := f.Root.ServerConfig()
	cfg.SetBackchannelAuthenticationRequestStore(f.requests)
	cfg.SetLogger(slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if s.configure != nil {
		s.configure(f.WicketPipeline)
	}
	f.Initialize()
	t.Cleanup(f.TestServer.Close)
	f.BrowserClient.AllowAutoRedirect = false
	f.users = &userDirectory{ProfileService: f.Profile, disabled: map[string]bool{}}
	f.Profile = f.users
	f.issuer = f.discovery()["issuer"].(string)
	return f
}

func (f *hintFixture) discovery() map[string]any {
	f.t.Helper()
	response, err := http.Get(f.TestServer.URL + integration_common.DiscoveryEndpoint)
	require.NoError(f.t, err)
	defer func() { _ = response.Body.Close() }()
	document := map[string]any{}
	require.NoError(f.t, json.NewDecoder(response.Body).Decode(&document))
	return document
}

type hintAnswer struct {
	status int
	body   string
	header http.Header
}

func (a hintAnswer) get(name string) string { return gjson.Get(a.body, name).String() }

func (f *hintFixture) post(endpoint, client string, form url.Values) hintAnswer {
	f.t.Helper()
	form = maps.Clone(form)
	form.Set("client_id", client)
	form.Set("client_secret", "secret")
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+endpoint, form)
	require.NoError(f.t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(f.t, err)
	return hintAnswer{status: response.StatusCode, body: string(body), header: response.Header}
}

// signIn signs the user in with the given further claims and has client redeem
// a code.
func (f *hintFixture) signIn(client, scope string, further ...*claimspkg.Claim) hintAnswer {
	f.t.Helper()
	list := append([]*claimspkg.Claim{claimspkg.NewClaim(claimspkg.WithClaimType("sub"), claimspkg.WithClaimValue(hintUser))}, further...)
	require.NoError(f.t, f.LoginWithPrincipal(claimspkg.NewClaimsPrincipal(claimspkg.WithClaimsPrincipalIdentity(
		claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("test"), claimspkg.WithClaims(list))))))
	authorization := f.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId: client, ResponseType: "code", Scope: scope, RedirectUri: hintRedirect, State: "state", Nonce: "nonce",
	})
	require.NotNil(f.t, authorization)
	issued := f.post(integration_common.TokenEndpoint, client, url.Values{
		"grant_type": {"authorization_code"}, "code": {authorization.Code()}, "redirect_uri": {hintRedirect},
	})
	require.Equal(f.t, http.StatusOK, issued.status, issued.body)
	return issued
}

// idToken signs the user in and returns the identity token client receives.
func (f *hintFixture) idToken(client string) string {
	f.t.Helper()
	token := f.signIn(client, "openid").get("id_token")
	require.NotEmpty(f.t, token)
	return token
}

// start sends a CIBA request of client1 with parameters besides the scope.
func (f *hintFixture) start(parameters url.Values) hintAnswer {
	f.t.Helper()
	form := url.Values{"scope": {"openid scope1 offline_access"}}
	maps.Copy(form, parameters)
	return f.post(integration_common.BackchannelAuthenticationEndpoint, "client1", form)
}

// refused checks that parameters are answered with a 400 and code, and that no
// request is stored.
func (f *hintFixture) refused(code string, parameters url.Values) {
	f.t.Helper()
	f.refusedWith(code, "", parameters)
}

func (f *hintFixture) refusedWith(code, description string, parameters url.Values) {
	f.t.Helper()
	before := f.requests.stored.Load()
	got := f.start(parameters)
	require.Equal(f.t, http.StatusBadRequest, got.status, got.body)
	require.Equal(f.t, code, got.get("error"), got.body)
	require.Empty(f.t, got.get("auth_req_id"), got.body)
	require.Equal(f.t, description, got.get("error_description"), got.body)
	require.Contains(f.t, got.header.Get("Cache-Control"), "no-store")
	require.Equal(f.t, before, f.requests.stored.Load(), "a refused request was stored")
}

// failed checks that parameters are answered with the fixed server error.
func (f *hintFixture) failed(parameters url.Values) {
	f.t.Helper()
	before := f.requests.stored.Load()
	got := f.start(parameters)
	require.Equal(f.t, http.StatusInternalServerError, got.status, got.body)
	require.Equal(f.t, "Internal Server Error\n", got.body)
	require.Equal(f.t, before, f.requests.stored.Load(), "a failed request was stored")
}

// accepted checks that parameters start a request of subject and returns its
// auth_req_id.
func (f *hintFixture) accepted(subject string, parameters url.Values) string {
	f.t.Helper()
	got := f.start(parameters)
	require.Equal(f.t, http.StatusOK, got.status, got.body)
	id := got.get("auth_req_id")
	require.NotEmpty(f.t, id, got.body)
	stored := f.read(id)
	require.Equal(f.t, subject, stored.GrantSubjectId())
	return id
}

func (f *hintFixture) read(id string) storage_models.BackchannelAuthenticationRequest {
	f.t.Helper()
	stored, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
	require.NoError(f.t, err)
	return *stored
}

func (f *hintFixture) approve(id string, change func(*storage_models.BackchannelAuthenticationRequest)) {
	f.t.Helper()
	settled := f.read(id)
	settled.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	if change != nil {
		change(&settled)
	}
	require.NoError(f.t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &settled, settled.Version))
}

func (f *hintFixture) redeem(id string) hintAnswer {
	f.t.Helper()
	return f.post(integration_common.TokenEndpoint, "client1", url.Values{
		"grant_type": {wicket.GrantTypeBackchannelAuthentication}, "auth_req_id": {id},
	})
}

func (f *hintFixture) notRedeemed(id string) {
	f.t.Helper()
	got := f.redeem(id)
	require.Equal(f.t, http.StatusBadRequest, got.status, got.body)
	require.Equal(f.t, "invalid_grant", got.get("error"), got.body)
}

func claimsOfToken(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	out := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func (f *hintFixture) credential() *tokens.SigningCredentials {
	f.t.Helper()
	credential, err := f.SigningCredentialStores[0].GetSigningCredentials(context.Background())
	require.NoError(f.t, err)
	return credential
}

// resign signs the claims of token anew with credential, after change.
func (f *hintFixture) resign(credential *tokens.SigningCredentials, token string, change func(map[string]any)) string {
	f.t.Helper()
	payload := claimsOfToken(f.t, token)
	if change != nil {
		change(payload)
	}
	raw, err := json.Marshal(payload)
	require.NoError(f.t, err)
	headers := jws.NewHeaders()
	require.NoError(f.t, headers.Set(jws.TypeKey, "JWT"))
	require.NoError(f.t, headers.Set(jws.KeyIDKey, credential.Kid))
	algorithm, ok := jwa.LookupSignatureAlgorithm(credential.Algorithm)
	require.True(f.t, ok)
	signed, err := jws.Sign(raw, jws.WithKey(algorithm, credential.Key, jws.WithProtectedHeaders(headers)))
	require.NoError(f.t, err)
	return string(signed)
}

func newRsaCredential(t *testing.T, kid string) *tokens.SigningCredentials {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm("RS256"), tokens.WithKid(kid))
	require.NoError(t, err)
	return credential
}

func TestTheDefaultValidatorRefusesUnverifiedHints(t *testing.T) {
	t.Parallel()
	f := newHintFixture(t, hintSetup{})
	for _, name := range hintNames {
		for _, value := range []string{hintUser, "alice@example.com", "a.b.c"} {
			f.refused(unknownUser, url.Values{name: {value}})
		}
	}
	require.Empty(t, f.users.takeAsked())
}

// Derived from: OpenID Connect CIBA Core 1.0, sections 7.1 and 14. The user of
// a request with an identity token as the hint is the user the token was
// issued for: the tokens, the revocation and the check of the user agree.
func TestAnIdentityTokenHintNamesItsUser(t *testing.T) {
	t.Parallel()

	t.Run("redeemed", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		id := f.accepted(hintUser, url.Values{hintIdToken: {f.idToken("client1")}})
		require.Equal(t, []string{hintUser}, f.users.takeAsked())
		request := f.read(id)
		require.Empty(t, request.SubjectId)
		var types []string
		for claim := range claimsOf(request.Subject) {
			types = append(types, claim.Type)
		}
		require.Equal(t, []string{"sub"}, types, "claims of the hint besides sub")

		f.approve(id, nil)
		issued := f.redeem(id)
		require.Equal(t, http.StatusOK, issued.status, issued.body)
		for _, name := range []string{"id_token", "access_token"} {
			require.Equal(t, hintUser, claimsOfToken(t, issued.get(name))["sub"], name)
		}
	})
	t.Run("grants of the user revoked", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		hint := f.idToken("client1")
		id := f.accepted(hintUser, url.Values{hintIdToken: {hint}})
		f.approve(id, nil)
		require.NoError(t, godi.GetRequired[services.PersistedGrantService](f.Root).RemoveAllGrantsAsync(context.Background(), hintUser, "", ""))
		f.notRedeemed(id)

		// The hint itself is not a grant: a new request may be made with it,
		// which the user has to approve again.
		f.accepted(hintUser, url.Values{hintIdToken: {hint}})
	})
	t.Run("user disabled after the approval", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		id := f.accepted(hintUser, url.Values{hintIdToken: {f.idToken("client1")}})
		f.approve(id, nil)
		f.users.takeAsked()
		f.users.disable(hintUser)
		f.notRedeemed(id)
		require.Equal(t, []string{hintUser}, f.users.takeAsked())
	})
	t.Run("user disabled before the request", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		hint := f.idToken("client1")
		f.users.disable(hintUser)
		f.refused(unknownUser, url.Values{hintIdToken: {hint}})
		require.Equal(t, []string{hintUser}, f.users.takeAsked())
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		expired := f.resign(f.credential(), f.idToken("client1"), func(payload map[string]any) {
			past := time.Now().Add(-30 * 24 * time.Hour)
			payload["iat"], payload["nbf"], payload["exp"] = past.Unix(), past.Unix(), past.Add(5*time.Minute).Unix()
		})
		f.accepted(hintUser, url.Values{hintIdToken: {expired}})
	})
}

// claimsOf iterates over the claims of principal.
func claimsOf(principal *claimspkg.ClaimsPrincipal) func(func(*claimspkg.Claim) bool) {
	return func(yield func(*claimspkg.Claim) bool) {
		for _, identity := range principal.Identities {
			for _, claim := range identity.Claims() {
				if !yield(claim) {
					return
				}
			}
		}
	}
}

func TestAnIdentityTokenHintHasToBeIssuedToTheClient(t *testing.T) {
	t.Parallel()
	f := newHintFixture(t, hintSetup{})
	hint := f.idToken("client1")
	// The unchanged token serves; what is refused below is refused for the
	// change.
	f.accepted(hintUser, url.Values{hintIdToken: {f.resign(f.credential(), hint, nil)}})

	parts := strings.Split(hint, ".")
	payload := claimsOfToken(t, hint)
	payload["sub"] = "somebody-else"
	forged, err := json.Marshal(payload)
	require.NoError(t, err)
	for name, token := range map[string]string{
		"another issuer":            f.resign(f.credential(), hint, func(payload map[string]any) { payload["iss"] = "https://other.example" }),
		"another client":            f.idToken("client2"),
		"another key":               f.resign(newRsaCredential(t, f.credential().Kid), hint, nil),
		"changed payload":           parts[0] + "." + base64.RawURLEncoding.EncodeToString(forged) + "." + parts[2],
		"no signature":              parts[0] + "." + parts[1] + ".",
		"no subject":                f.resign(f.credential(), hint, func(payload map[string]any) { delete(payload, "sub") }),
		"empty subject":             f.resign(f.credential(), hint, func(payload map[string]any) { payload["sub"] = "" }),
		"subject that is no string": f.resign(f.credential(), hint, func(payload map[string]any) { payload["sub"] = 7 }),
	} {
		t.Run(name, func(t *testing.T) {
			f.t = t
			f.refused(unknownUser, url.Values{hintIdToken: {token}})
		})
	}
}

// TestOtherTokensOfTheServerAreNoIdentityTokenHints presents a logout token
// and access tokens addressed to the client, which carry a valid signature,
// the issuer, the audience and the user of an identity token.
func TestOtherTokensOfTheServerAreNoIdentityTokenHints(t *testing.T) {
	t.Parallel()
	setup := hintSetup{configure: func(p *integration_common.WicketPipeline) {
		api := storage_models.NewApiResource()
		api.Name = "client1"
		api.Scopes = []string{"scope1"}
		p.ApiResources = append(p.ApiResources, api)
	}}

	t.Run("logout token", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, setup)
		token, err := godi.GetRequired[services.TokenCreationService](f.Root).CreateToken(context.Background(), &storage_models.Token{
			Type: services_impl.TokenTypesLogoutToken, Issuer: f.issuer, Audiences: []string{"client1"}, Lifetime: 120,
			Claims: []*claimspkg.Claim{claimspkg.NewClaim(claimspkg.WithClaimType("sub"), claimspkg.WithClaimValue(hintUser))},
		})
		require.NoError(t, err)
		f.refused(unknownUser, url.Values{hintIdToken: {token}})
	})
	types := map[string]string{"JWT": "JWT", "empty": "", "at+jwt": "at+jwt"}
	for issuedName, issuedType := range types {
		for sentName, sentType := range types {
			t.Run(fmt.Sprintf("access token issued as %s, sent under %s", issuedName, sentName), func(t *testing.T) {
				t.Parallel()
				f := newHintFixture(t, setup)
				f.Options.AccessTokenJwtType = issuedType
				token := f.signIn("client1", "openid scope1").get("access_token")
				payload := claimsOfToken(t, token)
				require.Contains(t, []any{"client1", []any{"client1"}}, payload["aud"])
				require.Equal(t, hintUser, payload["sub"])
				f.Options.AccessTokenJwtType = sentType
				f.refused(unknownUser, url.Values{hintIdToken: {token}})
			})
		}
	}
}

// TestIdentityTokenHintOfAUserWithAClientIdClaim signs in a user who carries a
// claim named client_id, registered in the UserClaims of openid.
func TestIdentityTokenHintOfAUserWithAClientIdClaim(t *testing.T) {
	t.Parallel()
	for name, unscoped := range map[string]bool{"scoped claims": false, "unscoped claims": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newHintFixture(t, hintSetup{configure: func(p *integration_common.WicketPipeline) {
				p.IdentityScopes[0].UserClaims = append(p.IdentityScopes[0].UserClaims, "client_id")
				p.Users[0].Claims = append(p.Users[0].Claims, claimspkg.NewClaim(claimspkg.WithClaimType("client_id"), claimspkg.WithClaimValue("client1")))
				if unscoped {
					p.Root.ServerConfig().AllowUnscopedTokenClaims()
				}
			}})
			f.Clients[0].AlwaysIncludeUserClaimsInIdToken = true
			hint := f.signIn("client1", "openid", claimspkg.NewClaim(claimspkg.WithClaimType("client_id"), claimspkg.WithClaimValue("client1"))).get("id_token")
			_, carried := claimsOfToken(t, hint)["client_id"]
			require.Equal(t, unscoped, carried)
			if unscoped {
				f.refused(unknownUser, url.Values{hintIdToken: {hint}})
				return
			}
			f.accepted(hintUser, url.Values{hintIdToken: {hint}})
		})
	}
}

func TestIdentityTokenHintAfterAKeyRotation(t *testing.T) {
	t.Parallel()
	for name, withdrawn := range map[string]bool{"old key published": false, "old key withdrawn": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newHintFixture(t, hintSetup{})
			hint := f.idToken("client1")
			f.AddSigningCredential(newRsaCredential(t, "next"))
			f.SigningCredentialStores = f.SigningCredentialStores[1:]
			if withdrawn {
				f.ValidationKeysStores = f.ValidationKeysStores[1:]
			}
			f.accepted(hintUser, url.Values{hintIdToken: {f.idToken("client1")}})
			if withdrawn {
				f.refused(unknownUser, url.Values{hintIdToken: {hint}})
				return
			}
			f.accepted(hintUser, url.Values{hintIdToken: {hint}})
		})
	}
}

const hintStoreFailureText = "store unreachable: injected-detail"

type failingValidationKeys struct{}

func (failingValidationKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return nil, &hintStoreFailure{}
}

// laterFailingClientStore serves the client that authenticates and fails the
// reads after it, once armed.
type laterFailingClientStore struct {
	*storage_memory.MemoryClientStore
	armed atomic.Bool
	reads atomic.Int64
}

func (s *laterFailingClientStore) FindClientById(ctx context.Context, clientId string) (*storage_models.Client, error) {
	if s.armed.Load() && s.reads.Add(1) > 1 {
		return nil, &hintStoreFailure{}
	}
	return s.MemoryClientStore.FindClientById(ctx, clientId)
}

// hintStoreFailure is the error of a store that cannot be read.
type hintStoreFailure struct{}

func (*hintStoreFailure) Error() string { return hintStoreFailureText }

// failureNamesItsCause checks that the record of a failed validation names the
// type of the store's error and that nothing repeats its text.
func (f *hintFixture) failureNamesItsCause(logs string) {
	f.t.Helper()
	require.NotContains(f.t, logs, hintStoreFailureText)
	var records []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, "Backchannel authentication user validation failed") {
			records = append(records, line)
		}
	}
	require.Len(f.t, records, 1, logs)
	require.Contains(f.t, records[0], "level=ERROR")
	require.Contains(f.t, records[0], "clientId=client1")
	require.Contains(f.t, records[0], "errorType=*ciba.hintStoreFailure")
}

// A failure of the server says nothing about the hint: it is a server error,
// not an unknown user.
func TestAServerFailureIsNoRefusalOfTheHint(t *testing.T) {
	t.Parallel()
	t.Run("validation keys", func(t *testing.T) {
		t.Parallel()
		f := newHintFixture(t, hintSetup{})
		hint := f.idToken("client1")
		f.ValidationKeysStores = []storage.ValidationKeysStore{failingValidationKeys{}}
		f.logs.take()
		f.failed(url.Values{hintIdToken: {hint}})
		logs := f.logs.take()
		f.failureNamesItsCause(logs)
		require.NotContains(t, logs, hint)
	})
	t.Run("client store", func(t *testing.T) {
		t.Parallel()
		clients := &laterFailingClientStore{}
		f := newHintFixture(t, hintSetup{configure: func(p *integration_common.WicketPipeline) {
			store, err := storage_memory.NewMemoryClientStore(p.Clients)
			require.NoError(t, err)
			clients.MemoryClientStore = store
			p.ClientStore = clients
		}})
		hint := f.idToken("client1")
		f.logs.take()
		clients.armed.Store(true)
		f.failed(url.Values{hintIdToken: {hint}})
		require.Equal(t, int64(2), clients.reads.Load())
		logs := f.logs.take()
		f.failureNamesItsCause(logs)
		require.NotContains(t, logs, hint)
	})
}

// TestLoginHintAsSubject declares the transition: the login_hint is the user's
// identifier, the other hints are treated as ever.
func TestLoginHintAsSubject(t *testing.T) {
	t.Parallel()
	declared := func(p *integration_common.WicketPipeline) { p.Root.ServerConfig().AllowLoginHintAsSubject() }
	f := newHintFixture(t, hintSetup{configure: declared})
	id := f.accepted("carol", url.Values{hintLoginHint: {"carol"}})
	require.Equal(t, []string{"carol"}, f.users.takeAsked())
	f.approve(id, nil)
	issued := f.redeem(id)
	require.Equal(t, http.StatusOK, issued.status, issued.body)
	require.Equal(t, "carol", claimsOfToken(t, issued.get("id_token"))["sub"])

	f.refused(unknownUser, url.Values{hintIdToken: {"carol"}})
	f.refused(unknownUser, url.Values{hintToken: {"carol"}})
	f.accepted(hintUser, url.Values{hintIdToken: {f.idToken("client1")}})
	f.users.disable("carol")
	f.refused(unknownUser, url.Values{hintLoginHint: {"carol"}})

	// A validator of the host's own decides alone.
	own := newHintFixture(t, hintSetup{configure: declared, users: &scriptedUsers{err: wicket.BackchannelAuthenticationErrorsUnknownUserId}})
	own.refused(unknownUser, url.Values{hintLoginHint: {"carol"}})
}

// scriptedUsers is a host's user validator with a fixed answer.
type scriptedUsers struct {
	mu      sync.Mutex
	calls   int
	last    validators_models.BackchannelAuthenticationUserValidationContext
	subject string
	err     error
}

func (u *scriptedUsers) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.last = *validation
	if u.subject != "" {
		validation.Subject = claimspkg.NewClaimsPrincipal(claimspkg.WithClaimsPrincipalIdentity(claimspkg.NewClaimsIdentity(
			claimspkg.WithAuthenticationType("test"),
			claimspkg.WithClaims([]*claimspkg.Claim{claimspkg.NewClaim(claimspkg.WithClaimType("sub"), claimspkg.WithClaimValue(u.subject))}))))
	}
	return u.err
}

func (u *scriptedUsers) takeCalls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	calls := u.calls
	u.calls = 0
	return calls
}

// Derived from: OpenID Connect CIBA Core 1.0, sections 7.1, 7.2 and 13. A
// request carries exactly one hint, given once, whoever validates it.
func TestARequestCarriesExactlyOneHint(t *testing.T) {
	t.Parallel()
	users := &scriptedUsers{subject: hintUser}
	for name, f := range map[string]*hintFixture{
		"default validator": newHintFixture(t, hintSetup{}),
		"host validator":    newHintFixture(t, hintSetup{users: users}),
	} {
		hint := f.idToken("client1")
		for hints, parameters := range map[string]url.Values{
			"none":                         {},
			"empty":                        {hintLoginHint: {""}},
			"all empty":                    {hintLoginHint: {""}, hintIdToken: {""}, hintToken: {""}},
			"login and identity token":     {hintLoginHint: {"bob"}, hintIdToken: {hint}},
			"login and login hint token":   {hintLoginHint: {"bob"}, hintToken: {"token"}},
			"identity and login token":     {hintIdToken: {hint}, hintToken: {"token"}},
			"three":                        {hintLoginHint: {"bob"}, hintIdToken: {hint}, hintToken: {"token"}},
			"login hint repeated":          {hintLoginHint: {"bob", "bob"}},
			"identity token repeated":      {hintIdToken: {hint, hint}},
			"login hint token repeated":    {hintToken: {"token", "token"}},
			"repeated, the first is empty": {hintIdToken: {"", hint}},
			"repeated and empty":           {hintLoginHint: {"", ""}, hintIdToken: {hint}},
		} {
			t.Run(name+"/"+hints, func(t *testing.T) {
				f.t = t
				description := ""
				for hint, list := range parameters {
					if len(list) > 1 {
						description = hint + " must not be repeated"
					}
				}
				f.refusedWith("invalid_request", description, parameters)
				require.Zero(t, users.takeCalls(), "the user validator was asked")
				require.Empty(t, f.users.takeAsked())
			})
		}
		// Empty parameters beside the one hint count as absent.
		t.Run(name+"/one", func(t *testing.T) {
			f.t = t
			f.accepted(hintUser, url.Values{hintIdToken: {hint}, hintLoginHint: {""}, hintToken: {""}})
		})
		users.takeCalls()
	}
}

// TestTheRequestObjectAloneNamesTheHint sends one hint in a signed request
// object and others in the form.
func TestTheRequestObjectAloneNamesTheHint(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	users := &scriptedUsers{subject: hintUser}
	f := newHintFixture(t, hintSetup{users: users, configure: func(p *integration_common.WicketPipeline) {
		public, err := jwk.Import(key.Public())
		require.NoError(t, err)
		require.NoError(t, public.Set(jwk.KeyIDKey, "request"))
		raw, err := json.Marshal(public)
		require.NoError(t, err)
		secret := storage_models.NewSecret()
		secret.Type = wicket.SecretTypesJsonWebKey
		secret.Value = string(raw)
		p.Clients[0].ClientSecrets = append(p.Clients[0].ClientSecrets, secret)
		p.Clients[0].BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
		p.Root.ServerConfig().SetReplayRegistry(replay.NewMemoryRegistry())
		p.Root.ServerConfig().RequireAsymmetricRequestObjects()
	}})
	sequence := 0
	object := func(hints map[string]any) string {
		sequence++
		payload := map[string]any{
			"iss": "client1", "aud": f.issuer, "jti": fmt.Sprintf("object-%d", sequence), "scope": "openid",
			"iat": time.Now().Unix(), "nbf": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}
		maps.Copy(payload, hints)
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, "request"))
		signed, err := jws.Sign(raw, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		return string(signed)
	}

	f.accepted(hintUser, url.Values{"request": {object(map[string]any{hintLoginHint: "object-user"})}, hintLoginHint: {"form-user"}, hintToken: {"token"}})
	require.Equal(t, "object-user", users.last.LoginHint)
	require.Empty(t, users.last.LoginHintToken)
	require.Equal(t, 1, users.takeCalls())

	f.refused("invalid_request", url.Values{"request": {object(nil)}, hintLoginHint: {"form-user"}})
	f.refused("invalid_request", url.Values{"request": {object(map[string]any{hintLoginHint: "object-user", hintToken: "token"})}})
	require.Zero(t, users.takeCalls())
}

func TestAnswersToTheErrorsOfAHostValidator(t *testing.T) {
	t.Parallel()
	const detail = "no user for bob@example.com"
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
		// logged tells whether an Error record names the type of the error.
		logged bool
	}{
		"unknown user":             {err: wicket.BackchannelAuthenticationErrorsUnknownUserId, status: 400, code: unknownUser},
		"unknown user, wrapped":    {err: fmt.Errorf("%s: %w", detail, wicket.BackchannelAuthenticationErrorsUnknownUserId), status: 400, code: unknownUser},
		"expired token":            {err: wicket.BackchannelAuthenticationErrorsExpiredLoginHintToken, status: 400, code: expiredHint},
		"expired token, wrapped":   {err: fmt.Errorf("%s: %w", detail, wicket.BackchannelAuthenticationErrorsExpiredLoginHintToken), status: 400, code: expiredHint},
		"invalid request":          {err: wicket.TokenErrorsInvalidRequest, status: 400, code: "invalid_request"},
		"invalid request, wrapped": {err: fmt.Errorf("%s: %w", detail, wicket.TokenErrorsInvalidRequest), status: 400, code: "invalid_request"},
		"server error":             {err: wicket.AuthorizeErrorsServerError, status: 500, logged: true},
		"server error, wrapped":    {err: fmt.Errorf("%s: %w", detail, wicket.AuthorizeErrorsServerError), status: 500, logged: true},
		"any other error":          {err: errors.New(detail), status: 400, code: "invalid_request", logged: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newHintFixture(t, hintSetup{users: &scriptedUsers{err: tc.err}})
			f.logs.take()
			hint := url.Values{hintLoginHint: {"bob@example.com"}}
			if tc.status == http.StatusInternalServerError {
				f.failed(hint)
			} else {
				f.refused(tc.code, hint)
			}
			logs := f.logs.take()
			require.NotContains(t, logs, "bob@example.com")
			named := false
			for line := range strings.Lines(logs) {
				named = named || strings.Contains(line, "level=ERROR") && strings.Contains(line, "clientId=client1") &&
					strings.Contains(line, fmt.Sprintf("errorType=%T", tc.err))
			}
			require.Equal(t, tc.logged, named, logs)
		})
	}
}

// TestAHostMayNameTheUserOnApproval keeps a user validator that accepts a hint
// and names nobody yet.
func TestAHostMayNameTheUserOnApproval(t *testing.T) {
	t.Parallel()
	f := newHintFixture(t, hintSetup{users: &scriptedUsers{}})
	id := f.accepted("", url.Values{hintLoginHint: {"bob"}})
	f.approve(id, func(request *storage_models.BackchannelAuthenticationRequest) {
		request.Subject = claimspkg.NewClaimsPrincipal(claimspkg.WithClaimsPrincipalIdentity(claimspkg.NewClaimsIdentity(
			claimspkg.WithAuthenticationType("test"),
			claimspkg.WithClaims([]*claimspkg.Claim{claimspkg.NewClaim(claimspkg.WithClaimType("sub"), claimspkg.WithClaimValue(hintUser))}))))
	})
	issued := f.redeem(id)
	require.Equal(t, http.StatusOK, issued.status, issued.body)
	require.Equal(t, hintUser, claimsOfToken(t, issued.get("id_token"))["sub"])

	id = f.accepted("", url.Values{hintLoginHint: {"bob"}})
	f.approve(id, nil)
	f.notRedeemed(id)
}

// TestARefusedHintIsLoggedWithoutItsText looks at everything the server logs
// while it refuses a hint.
func TestARefusedHintIsLoggedWithoutItsText(t *testing.T) {
	t.Parallel()
	f := newHintFixture(t, hintSetup{})
	hint := f.idToken("client1")
	withoutSubject := f.resign(f.credential(), hint, func(payload map[string]any) { delete(payload, "sub") })
	foreign := f.resign(f.credential(), hint, func(payload map[string]any) { payload["iss"] = "https://other.example" })
	otherClient := f.idToken("client2")
	forged := f.resign(newRsaCredential(t, "forged"), hint, nil)
	check := func(name, reason, hintName, value string) {
		t.Run(name, func(t *testing.T) {
			f.t = t
			f.logs.take()
			f.refused(unknownUser, url.Values{hintName: {value}})
			logs := f.logs.take()
			require.Equal(t, 1, strings.Count(logs, "Backchannel authentication hint refused"), logs)
			for line := range strings.Lines(logs) {
				if strings.Contains(line, "Backchannel authentication hint refused") {
					// client1 has a secret, so it is known who sent the hint.
					require.Contains(t, line, "level=WARN")
					require.Contains(t, line, "clientId=client1")
					require.Contains(t, line, "reason="+reason)
				}
			}
			require.NotContains(t, logs, value)
			require.NotContains(t, logs, hintUser)
			for _, part := range strings.Split(value, ".") {
				if len(part) > 8 {
					require.NotContains(t, logs, part)
				}
			}
		})
	}
	check("login hint", "hint_type_not_supported", hintLoginHint, "alice@example.com")
	check("login hint token", "hint_type_not_supported", hintToken, "alice-token-5521")
	check("text", "id_token_hint_not_valid", hintIdToken, "alice-text-90210")
	check("text with dots", "id_token_hint_not_valid", hintIdToken, "alice-text-1.alice-text-2.alice-text-3")
	check("issuer", "id_token_hint_not_valid", hintIdToken, foreign)
	check("audience", "id_token_hint_not_valid", hintIdToken, otherClient)
	check("signature", "id_token_hint_not_valid", hintIdToken, forged)
	check("subject", "id_token_hint_without_subject", hintIdToken, withoutSubject)
	f.users.disable(hintUser)
	check("disabled user", "user_not_active", hintIdToken, hint)
}

// The document says nothing about hints and does not depend on who validates
// them.
func TestDiscoveryDoesNotDependOnTheUserValidator(t *testing.T) {
	t.Parallel()
	normalized := func(s hintSetup) string {
		f := newHintFixture(t, s)
		raw, err := json.Marshal(f.discovery())
		require.NoError(t, err)
		return strings.ReplaceAll(string(raw), f.TestServer.URL, "https://issuer.example")
	}
	served := normalized(hintSetup{})
	require.Contains(t, served, wicket.DiscoveryBackchannelAuthenticationEndpoint)
	require.JSONEq(t, normalized(hintSetup{users: &scriptedUsers{subject: hintUser}}), served)
}
