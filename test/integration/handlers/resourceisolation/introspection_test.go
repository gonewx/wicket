// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/test/storeerrecho"
	"github.com/gonewx/wicket/validators"
)

const (
	inactiveToken       = `{"active":false}`
	internalServerError = "Internal Server Error\n"
	refusalMessage      = "Introspection refused: the token is not issued for the API resource that asks"
	uncheckedMessage    = "Introspection does not check whether the token audience names isolated API resources: call SetAudienceResourceStore"
)

// clientValidatedMessage is the record of the token validator that names the
// client of a token.
const clientValidatedMessage = "client configuration validation for client {clientId} succeeded."

// activeMembers are the members of the answer for an active token of a user.
var activeMembers = []string{"active", "aud", "auth_time", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"}

// overlappingResources share the scope mix, and ID and P list an identity
// scope. M1, M3, ID and D1 are isolated, and D1 is disabled.
var overlappingResources = []resource{
	{"M1", true, "mix"},
	{"M2", false, "mix"},
	{"M3", true, "mix"},
	{"Q", false, "mix"},
	{"ID", true, "id.read openid"},
	{"P", false, "p.read openid"},
	{"D1", true, "mix"},
}

// recordLog keeps the JSON log records of the server.
type recordLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *recordLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *recordLog) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}

func (l *recordLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// warnings returns the records with the level WARN, without their time.
func (l *recordLog) warnings(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(l.text()) {
		record := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		if record[slog.LevelKey] == "WARN" {
			delete(record, slog.TimeKey)
			out = append(out, record)
		}
	}
	return out
}

func refusalBy(name string) map[string]any {
	return map[string]any{"level": "WARN", "msg": refusalMessage, "api": identifier(name)}
}

type introspectionScene struct {
	*scene
	logs *recordLog
	// server serves introspection; it is the server of the scene unless a
	// test replaced the handler.
	server *httptest.Server
}

// eachTokenType runs run on a scene whose clients get JWT access tokens and on
// one whose clients get reference tokens.
func eachTokenType(t *testing.T, resources []resource, configure func(*scene), run func(*testing.T, *introspectionScene)) {
	t.Helper()
	for name, tokenType := range map[string]wicket.AccessTokenType{"jwt": wicket.AccessTokenTypeJwt, "reference": wicket.AccessTokenTypeReference} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &introspectionScene{logs: &recordLog{}}
			f.scene = newScene(t, resources, func(s *scene) {
				s.Root.ServerConfig().SetLogger(slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
				for _, c := range s.Clients {
					c.AccessTokenType = tokenType
					if c.ClientId == serviceClient {
						c.AllowedScopes = []string{"mix"}
					}
				}
				for _, api := range s.ApiResources {
					api.Enabled = api.Name != identifier("D1")
				}
				if configure != nil {
					configure(s)
				}
			})
			f.server = f.TestServer
			run(t, f)
		})
	}
}

// issue has the token service of the container sign or store an access token
// with an audience of the test's choice, as a token service of the host may.
func (f *introspectionScene) issue(t *testing.T, scope string, audience ...string) string {
	t.Helper()
	return f.issueFor(t, 3600, scope, audience...)
}

// issueFor is issue for a token that lives for lifetime seconds. A negative
// lifetime yields an expired one.
func (f *introspectionScene) issueFor(t *testing.T, lifetime int, scope string, audience ...string) string {
	t.Helper()
	token := &storage_models.Token{
		Type: wicket.TokenTypesAccessToken, Issuer: f.TestServer.URL, CreationTime: time.Now(), Lifetime: lifetime,
		ClientId: codeClient, AccessTokenType: f.client(codeClient).AccessTokenType, Audiences: audience,
	}
	add := func(claimType, value string) {
		token.Claims = append(token.Claims, claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value)))
	}
	add("sub", "alice")
	add("client_id", codeClient)
	for _, name := range strings.Fields(scope) {
		add("scope", name)
	}
	container := f.Root.CreateScope()
	defer func() { _ = container.Close() }()
	issued, err := godi.GetRequired[services.TokenService](container).CreateSecurityToken(t.Context(), token)
	require.NoError(t, err)
	return issued
}

// codeTokens runs the code flow for scope, naming resources in the
// authorization request and resource in the token request.
func (f *introspectionScene) codeTokens(t *testing.T, scope, resources, resource string) answer {
	t.Helper()
	got := f.redeemCode(t, codeClient, f.granted(t, codeRequest(scope, resources, "")).Code(), resource)
	require.Equal(t, http.StatusOK, got.status, got.body)
	return got
}

type introspected struct {
	status int
	header http.Header
	body   string
}

// ask introspects token as the resource with the short name name.
func (f *introspectionScene) ask(t *testing.T, name, token, accept string) introspected {
	t.Helper()
	return f.askWith(t, name, secret, token, accept)
}

func (f *introspectionScene) askWith(t *testing.T, name, password, token, accept string) introspected {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.server.URL+integration_common.IntrospectionEndpoint, strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	// The issuer follows the host, whichever server answers.
	req.Host = strings.TrimPrefix(f.TestServer.URL, "http://")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(identifier(name)), password)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	response, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	response.Header.Del("Date")
	return introspected{status: response.StatusCode, header: response.Header, body: string(body)}
}

// requireAnswer checks whether token is active for name.
func (f *introspectionScene) requireAnswer(t *testing.T, name, token string, active bool) map[string]any {
	t.Helper()
	got := f.ask(t, name, token, "")
	require.Equal(t, http.StatusOK, got.status, got.body)
	if !active {
		require.Equal(t, inactiveToken, strings.TrimSpace(got.body), "asked by %s", name)
		return nil
	}
	out := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(got.body), &out))
	require.Equal(t, true, out["active"], "asked by %s", name)
	return out
}

// signedAnswer introspects token as name, asking for a signed response, checks
// the signature and returns the protected header and the payload.
func (f *introspectionScene) signedAnswer(t *testing.T, name, token string) (http.Header, string, map[string]any) {
	t.Helper()
	got := f.ask(t, name, token, wicket.MediaTypesTokenIntrospectionJwt)
	require.Equal(t, http.StatusOK, got.status, got.body)
	require.Equal(t, wicket.MediaTypesTokenIntrospectionJwt, got.header.Get("Content-Type"))
	credential, err := f.SigningCredentialStores[0].GetSigningCredentials(t.Context())
	require.NoError(t, err)
	key, ok := credential.Key.(crypto.Signer)
	require.True(t, ok)
	payload, err := jws.Verify([]byte(got.body), jws.WithKey(jwa.RS256(), key.Public()))
	require.NoError(t, err)
	out := map[string]any{}
	require.NoError(t, json.Unmarshal(payload, &out))
	header, err := base64.RawURLEncoding.DecodeString(strings.Split(got.body, ".")[0])
	require.NoError(t, err)
	return got.header, string(header), out
}

// lookups is a resource store that only answers FindApiResourcesByName and
// notes the names of each call.
type lookups struct {
	storage.ResourceStore
	inner storage.ResourceStore
	mu    sync.Mutex
	names [][]string
}

func (s *lookups) FindApiResourcesByName(ctx context.Context, names []string) ([]*storage_models.ApiResource, error) {
	s.mu.Lock()
	s.names = append(s.names, slices.Clone(names))
	s.mu.Unlock()
	return s.inner.FindApiResourcesByName(ctx, names)
}

func (s *lookups) take() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := s.names
	s.names = nil
	return names
}

// audienceStoreProvider builds the introspection handler as a host does, with
// a resource store of its own for the audience, and resolves everything else
// from the container.
type audienceStoreProvider struct {
	godi.Provider
	resources storage.ResourceStore
}

func (p audienceStoreProvider) CreateScope() godi.Scope {
	return audienceStoreProvider{Provider: p.Provider.CreateScope(), resources: p.resources}
}

func (p audienceStoreProvider) GetService(t reflect.Type) any {
	if t != reflect.TypeFor[*handlers.IntrospectionHandler]() {
		return p.Provider.GetService(t)
	}
	handler := handlers.NewIntrospectionHandlerWithOptions(
		godi.GetRequired[validators.ApiSecretValidator](p.Provider),
		godi.GetRequired[validators.IntrospectionRequestValidator](p.Provider),
		godi.GetRequired[responses.IntrospectionResponseGenerator](p.Provider),
		godi.GetRequired[*config_options.WicketOptions](p.Provider),
		godi.GetRequired[*slog.Logger](p.Provider),
	)
	handler.ServeSignedResponses(
		godi.GetRequired[services.KeyMaterialService](p.Provider),
		godi.GetRequired[services.IssuerNameService](p.Provider),
		godi.GetRequired[services.SystemClock](p.Provider),
	)
	handler.SetAudienceResourceStore(p.resources)
	return handler
}

// withAudienceStore returns the scene with introspection served by a handler
// that looks audiences up in resources.
func (f *introspectionScene) withAudienceStore(t *testing.T, resources storage.ResourceStore) *introspectionScene {
	t.Helper()
	provider := audienceStoreProvider{Provider: f.Root, resources: resources}
	server := httptest.NewServer(hosting.ScopeMiddleware(provider)(f.Server.UseWicket()(http.NotFoundHandler())))
	t.Cleanup(server.Close)
	out := *f
	out.server = server
	return &out
}

func (f *introspectionScene) resourceStore() storage.ResourceStore {
	return godi.GetRequired[storage.ResourceStore](f.Root)
}

func TestIsolatedResourceRefusesTokensOfOthers(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		tokens := f.codeTokens(t, "openid mix offline_access", "", "")
		token := tokens.get("access_token")
		require.Equal(t, "M2 P Q | mix offline_access openid", f.reach(t, token))

		// ID lists an identity scope of the token.
		for _, name := range []string{"M1", "ID"} {
			f.logs.reset()
			f.requireAnswer(t, name, token, false)
			require.Equal(t, []map[string]any{refusalBy(name)}, f.logs.warnings(t))
			for _, value := range append(identifiers("M2 P Q"), token, "alice") {
				require.NotContains(t, f.logs.text(), value)
			}
			// Only the validation of the token names its client, whether or not
			// the token is refused.
			for line := range strings.Lines(f.logs.text()) {
				record := map[string]any{}
				require.NoError(t, json.Unmarshal([]byte(line), &record), line)
				if record[slog.LevelKey] != "DEBUG" || record[slog.MessageKey] != clientValidatedMessage {
					require.NotContains(t, line, codeClient)
				}
			}
		}

		f.logs.reset()
		got := f.requireAnswer(t, "M2", token, true)
		require.Equal(t, activeMembers, slices.Sorted(maps.Keys(got)))
		require.ElementsMatch(t, identifiers("M2 P Q"), list(got["aud"]))
		require.Equal(t, "mix", got["scope"])
		require.Equal(t, "alice", got["sub"])
		require.Equal(t, codeClient, got["client_id"])
		require.Empty(t, f.logs.warnings(t))
	})
}

func TestIsolatedResourceAcceptsTokensRequestedForIt(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		tokens := f.codeTokens(t, "openid mix offline_access", "M1 M3", "M1")
		refreshed := f.refreshWith(t, codeClient, tokens.get("refresh_token"), "M1")
		for _, got := range []answer{tokens, refreshed} {
			f.requireTokens(t, "M1 | mix offline_access", got)
			token := got.get("access_token")
			require.Equal(t, "mix", f.requireAnswer(t, "M1", token, true)["scope"])
			// Neither another isolated resource nor one that is not gets it.
			for _, name := range []string{"M3", "M2"} {
				f.logs.reset()
				f.requireAnswer(t, name, token, false)
				require.Equal(t, []map[string]any{refusalBy(name)}, f.logs.warnings(t))
			}
		}
		other := f.refreshWith(t, codeClient, refreshed.get("refresh_token"), "M3").get("access_token")
		f.requireAnswer(t, "M3", other, true)
		f.requireAnswer(t, "M1", other, false)
	})
}

func TestIntrospectionComparesTheAudience(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		const unregistered = "urn:example:host"
		m1, m2 := identifier("M1"), identifier("M2")
		for name, tc := range map[string]struct {
			scope             string
			audience          []string
			active, refusedTo string
			// silent are answers without a warning although inactive.
			silent string
		}{
			"no audience":                    {scope: "mix", active: "M2 Q", refusedTo: "M1"},
			"issuer":                         {scope: "mix", audience: []string{f.TestServer.URL}, active: "M2", refusedTo: "M1"},
			"issuer resources":               {scope: "mix", audience: []string{f.TestServer.URL + "/resources"}, active: "M2", refusedTo: "M1"},
			"client":                         {scope: "mix", audience: []string{codeClient}, active: "M2", refusedTo: "M1"},
			"not registered":                 {scope: "mix", audience: []string{unregistered}, active: "M2 Q", refusedTo: "M1"},
			"isolated":                       {scope: "mix", audience: []string{m1}, active: "M1", refusedTo: "M2 M3 Q"},
			"isolated and not registered":    {scope: "mix", audience: []string{unregistered, m1}, active: "M1", refusedTo: "M2 M3 Q"},
			"isolated and other":             {scope: "mix", audience: []string{m1, m2}, active: "M1 M2", refusedTo: "M3 Q"},
			"other case":                     {scope: "mix", audience: []string{strings.ToUpper(m1)}, active: "M2", refusedTo: "M1"},
			"trailing slash":                 {scope: "mix", audience: []string{m1 + "/"}, active: "M2", refusedTo: "M1"},
			"disabled and isolated":          {scope: "mix", audience: identifiers("D1"), refusedTo: "M1 M2 Q"},
			"named without a common scope":   {scope: "p.read", audience: identifiers("M1 M2 P"), active: "P", silent: "M1 M2", refusedTo: "ID"},
			"identity scope, other audience": {scope: "openid p.read", audience: identifiers("P"), active: "P", refusedTo: "ID"},
		} {
			t.Run(name, func(t *testing.T) {
				token := f.issue(t, tc.scope, tc.audience...)
				for _, caller := range strings.Fields(tc.active) {
					f.logs.reset()
					f.requireAnswer(t, caller, token, true)
					require.Empty(t, f.logs.warnings(t), "asked by %s", caller)
				}
				for _, caller := range strings.Fields(tc.silent) {
					f.logs.reset()
					f.requireAnswer(t, caller, token, false)
					require.Empty(t, f.logs.warnings(t), "asked by %s", caller)
				}
				for _, caller := range strings.Fields(tc.refusedTo) {
					f.logs.reset()
					f.requireAnswer(t, caller, token, false)
					require.Equal(t, []map[string]any{refusalBy(caller)}, f.logs.warnings(t))
				}
			})
		}
	})
}

func TestIntrospectionWithoutIsolatedResourcesIsUnchanged(t *testing.T) {
	t.Parallel()

	eachTokenType(t, []resource{{"M2", false, "mix"}, {"Q", false, "mix"}}, nil, func(t *testing.T, f *introspectionScene) {
		token := f.codeTokens(t, "openid mix", "M2", "M2").get("access_token")
		require.Equal(t, "M2 | mix", f.reach(t, token))
		f.logs.reset()
		named := f.requireAnswer(t, "M2", token, true)
		require.Equal(t, activeMembers, slices.Sorted(maps.Keys(named)))
		require.Equal(t, named, f.requireAnswer(t, "Q", token, true))
		require.Empty(t, f.logs.warnings(t))
	})
}

func TestIntrospectionFailsWhenTheAudienceCannotBeLookedUp(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		store := &storeerrecho.ResourceStore{Inner: f.resourceStore(), Fail: storeerrecho.Only("FindApiResourcesByName")}
		failing := f.withAudienceStore(t, store)
		token := f.issue(t, "mix", identifier("M1"))
		for _, accept := range []string{"", wicket.MediaTypesTokenIntrospectionJwt} {
			f.logs.reset()
			got := failing.ask(t, "M2", token, accept)
			require.Equal(t, http.StatusInternalServerError, got.status)
			require.Equal(t, internalServerError, got.body)
			require.Equal(t, "text/plain; charset=utf-8", got.header.Get("Content-Type"))
			logs := f.logs.text()
			require.Contains(t, logs, "*storeerrecho.Error")
			require.NotContains(t, logs, refusalMessage)
			require.Empty(t, storeerrecho.Leaks(logs+got.body, token, identifier("M1")))
		}
		require.Equal(t, []string{"FindApiResourcesByName", "FindApiResourcesByName"}, store.Failed())
	})
}

func TestIntrospectionLooksTheAudienceUpOnlyWhenNeeded(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		store := &lookups{inner: &storeerrecho.ResourceStore{Fail: storeerrecho.All}}
		failing := f.withAudienceStore(t, store)
		m1, m2 := identifier("M1"), identifier("M2")
		for _, tc := range []struct {
			caller   string
			audience []string
		}{
			{"M2", []string{m1, m2}},
			{"M1", []string{m1, "urn:example:host"}},
			{"M1", []string{m2}},
			{"M1", nil},
			{"M2", nil},
		} {
			token := f.issue(t, "mix", tc.audience...)
			for _, accept := range []string{"", "application/json"} {
				require.Equal(t, f.ask(t, tc.caller, token, accept), failing.ask(t, tc.caller, token, accept), "%s, audience %q", tc.caller, tc.audience)
			}
		}
		require.Empty(t, store.take())

		store = &lookups{inner: f.resourceStore()}
		counting := f.withAudienceStore(t, store)
		counting.requireAnswer(t, "M2", f.issue(t, "mix", "urn:example:host", identifier("Q"), "", "urn:example:host"), true)
		asked := store.take()
		require.Len(t, asked, 1)
		require.ElementsMatch(t, []string{"urn:example:host", identifier("Q")}, asked[0])
		counting.requireAnswer(t, "M2", f.issue(t, "mix", m1), false)
		require.Equal(t, [][]string{{m1}}, store.take())
	})
}

func TestRefusedIntrospectionLooksLikeAnUnknownToken(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		for caller, audience := range map[string]string{"M1": "M2", "M2": "M1"} {
			token := f.issue(t, "mix", identifier(audience))
			unknown := f.ask(t, caller, "no-such-token", "")
			require.Equal(t, unknown, f.ask(t, caller, token, ""))
			require.Equal(t, inactiveToken, strings.TrimSpace(unknown.body))

			headers, protected, payload := f.signedAnswer(t, caller, token)
			require.Equal(t, identifier(caller), payload["aud"])
			require.Equal(t, map[string]any{"active": false}, payload[wicket.ClaimTypesTokenIntrospection])
			unknownHeaders, unknownProtected, unknownPayload := f.signedAnswer(t, caller, "no-such-token")
			delete(payload, "iat")
			delete(unknownPayload, "iat")
			require.Equal(t, unknownPayload, payload)
			require.Equal(t, unknownProtected, protected)
			require.Equal(t, unknownHeaders, headers)
		}
	})
}

func TestInvalidTokenIsNotReportedAsRefused(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		for name, token := range map[string]string{
			"unknown":   "no-such-token",
			"malformed": "not.a.token",
			"expired":   f.issueFor(t, -3600, "mix", identifier("M2")),
		} {
			for _, caller := range []string{"M1", "M2", "Q"} {
				f.logs.reset()
				f.requireAnswer(t, caller, token, false)
				_, _, payload := f.signedAnswer(t, caller, token)
				require.Equal(t, map[string]any{"active": false}, payload[wicket.ClaimTypesTokenIntrospection])
				require.Empty(t, f.logs.warnings(t), "%s token, asked by %s", name, caller)
			}
		}
	})
}

func TestIsolationSetAfterTheGrant(t *testing.T) {
	t.Parallel()

	for name, update := range map[string]bool{"saved claims": false, "updated claims": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachTokenType(t, []resource{{"M2", false, "mix"}, {"Q", false, "mix"}, {"R", false, "mix r.read"}}, func(s *scene) {
				s.client(codeClient).UpdateAccessTokenClaimsOnRefresh = update
			}, func(t *testing.T, f *introspectionScene) {
				tokens := f.codeTokens(t, "openid mix offline_access", "", "")
				single := f.codeTokens(t, "openid mix", "M2", "M2").get("access_token")
				f.requireAnswer(t, "Q", single, true)

				f.api("M2").RequireResourceGap = true
				f.requireAnswer(t, "M2", tokens.get("access_token"), true)
				f.requireAnswer(t, "Q", tokens.get("access_token"), true)
				f.requireAnswer(t, "M2", single, true)
				f.requireAnswer(t, "Q", single, false)

				refreshed := f.refreshWith(t, codeClient, tokens.get("refresh_token"), "")
				require.Equal(t, http.StatusOK, refreshed.status, refreshed.body)
				f.requireAnswer(t, "M2", refreshed.get("access_token"), !update)
				f.requireAnswer(t, "Q", refreshed.get("access_token"), true)
			})
		})
	}
}

func TestIsolatedResourceAndReferenceTokenStoreFailure(t *testing.T) {
	t.Parallel()

	var fail atomic.Bool
	logs := &recordLog{}
	f := &introspectionScene{logs: logs}
	f.scene = newScene(t, overlappingResources, func(s *scene) {
		s.Root.ServerConfig().SetLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		s.ReferenceTokenStore = &storeerrecho.ReferenceTokenStore{Inner: s.references, Fail: func(method string) bool {
			return fail.Load() && method == "GetReferenceToken"
		}}
		s.client(codeClient).AccessTokenType = wicket.AccessTokenTypeReference
	})
	f.server = f.TestServer
	token := f.issue(t, "mix", identifier("M2"))
	f.requireAnswer(t, "M1", token, false)

	fail.Store(true)
	logs.reset()
	got := f.ask(t, "M1", token, "")
	require.Equal(t, http.StatusInternalServerError, got.status)
	require.Equal(t, internalServerError, got.body)
	require.Empty(t, storeerrecho.Leaks(logs.text()+got.body, token))
}

func TestIsolatedResourceWithWrongSecret(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		token := f.issue(t, "mix", identifier("M2"))
		f.logs.reset()
		got := f.askWith(t, "M1", "wrong", token, "")
		require.Equal(t, http.StatusUnauthorized, got.status)
		require.JSONEq(t, `{"error":"invalid_client"}`, got.body)
		require.Equal(t, `Basic realm="wicket"`, got.header.Get("WWW-Authenticate"))
		require.NotContains(t, f.logs.text(), refusalMessage)
	})
}

func TestTokensForIsolatedResourcesByGrant(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		t.Run("code, not named by the authorization request", func(t *testing.T) {
			code := f.granted(t, codeRequest("openid mix offline_access", "", "")).Code()
			requireInvalidTarget(t, f.redeemCode(t, codeClient, code, "M1"))
			tokens := f.codeTokens(t, "openid mix offline_access", "", "")
			requireInvalidTarget(t, f.refreshWith(t, codeClient, tokens.get("refresh_token"), "M1"))
		})
		t.Run("ciba", func(t *testing.T) {
			tokens := f.ciba(t, "openid mix offline_access", "M1")
			f.requireTokens(t, "M1 | mix offline_access", tokens)
			f.requireAnswer(t, "M1", tokens.get("access_token"), true)
			refreshed := f.refreshWith(t, cibaClient, tokens.get("refresh_token"), "M1")
			f.requireTokens(t, "M1 | mix offline_access", refreshed)
			f.requireAnswer(t, "M1", refreshed.get("access_token"), true)
		})
		t.Run("client credentials", func(t *testing.T) {
			form := func() url.Values {
				return url.Values{"grant_type": {wicket.GrantTypeClientCredentials}, "scope": {"mix"}}
			}
			f.requireAnswer(t, "M1", f.tokens(t, serviceClient, "M1", form()).get("access_token"), true)
			f.requireAnswer(t, "M1", f.tokens(t, serviceClient, "", form()).get("access_token"), false)
		})
	})
}

func TestAssembledIntrospectionNeverReportsAMissingStore(t *testing.T) {
	t.Parallel()

	eachTokenType(t, overlappingResources, nil, func(t *testing.T, f *introspectionScene) {
		f.logs.reset()
		f.requireAnswer(t, "M2", f.issue(t, "mix", "urn:example:host"), true)
		f.requireAnswer(t, "M2", f.issue(t, "mix", identifier("M1")), false)
		require.NotContains(t, f.logs.text(), uncheckedMessage)
	})
}
