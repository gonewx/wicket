// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package checksession

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/pushedauth"
	sessionpkg "github.com/gonewx/wicket/session"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	sessionCookieName = "wicket.session"
	stateCookieName   = "wicket.session.state"

	implicitClient = "rp.implicit"
	consentClient  = "rp.consent"
	hybridClient   = "rp.hybrid"
	clientSecret   = "secret"

	callback = "https://rp.example/callback"
	rpOrigin = "https://rp.example"
	// spelledCallback has the same origin, written another way.
	spelledCallback = "https://RP.Example:443/other"
	// unencodedCallback has a host name browsers spell in another way.
	unencodedCallback = "https://bücher.example/callback"
)

// browser keeps the cookies of the server as a browser does, with the
// attributes the cookie jar of net/http does not hand back, and the Set-Cookie
// fields of the last response.
type browser struct {
	inner http.RoundTripper

	mu      sync.Mutex
	cookies []*http.Cookie
	last    []*http.Cookie
}

func (b *browser) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := b.inner.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = response.Cookies()
	for _, cookie := range b.last {
		b.drop(cookie.Name)
		if cookie.MaxAge >= 0 {
			b.cookies = append(b.cookies, cookie)
		}
	}
	return response, nil
}

func (b *browser) drop(name string) {
	var kept []*http.Cookie
	for _, cookie := range b.cookies {
		if cookie.Name != name {
			kept = append(kept, cookie)
		}
	}
	b.cookies = kept
}

// lastWrites are the names the last response sets, those it clears marked.
func (b *browser) lastWrites() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	names := []string{}
	for _, cookie := range b.last {
		name := cookie.Name
		if cookie.MaxAge < 0 {
			name += " cleared"
		}
		names = append(names, name)
	}
	return names
}

// scriptCookies are the cookies the script of a page reads: a cookie with
// HttpOnly is not among them.
func (b *browser) scriptCookies() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	pairs := []string{}
	for _, cookie := range b.cookies {
		if !cookie.HttpOnly {
			pairs = append(pairs, cookie.Name+"="+cookie.Value)
		}
	}
	return pairs
}

// scene is a provider with server-side sessions and one browser.
type scene struct {
	*integration_common.WicketPipeline
	browser *browser
}

func newScene(t *testing.T, revoking bool) *scene {
	t.Helper()
	f := &scene{WicketPipeline: integration_common.NewWicketPipeline()}
	f.EnablePushedAuthorization(pushedauth.Options{})
	if revoking {
		cfg := f.Root.ServerConfig()
		cfg.SetRevokeGrantsOnSessionSubjectChange(true)
		cfg.SetSessionCookieDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	}

	openid := storage_models.IdentityResourcesOpenId()
	openid.Required = false
	f.IdentityScopes = append(f.IdentityScopes, openid)
	scope := storage_models.NewApiScope()
	scope.Name = "api"
	f.ApiScopes = append(f.ApiScopes, scope)
	api := storage_models.NewApiResource()
	api.Name = "https://api.example"
	api.Scopes = []string{"api"}
	api.RequireResourceGap = true
	f.ApiResources = append(f.ApiResources, api)

	for id, grants := range map[string][]string{
		implicitClient: wicket.GrantTypesImplicit,
		consentClient:  wicket.GrantTypesCode,
		hybridClient:   wicket.GrantTypesHybrid,
	} {
		client := storage_models.NewClient()
		client.ClientId = id
		require.NoError(t, client.SetAllowedGrantTypes(grants))
		secret := storage_models.NewSecret()
		secret.Value = utils.Sha256(clientSecret)
		client.ClientSecrets = []*storage_models.Secret{secret}
		client.RequirePkce = false
		client.RequireConsent = id != implicitClient
		client.AllowAccessTokensViaBrowser = true
		client.AllowedScopes = []string{"openid", "api"}
		client.RedirectUris = []string{callback, spelledCallback, unencodedCallback}
		f.Clients = append(f.Clients, client)
	}

	f.Initialize()
	t.Cleanup(f.TestServer.Close)
	f.Options.ServerSideSessions.Enabled = true
	f.Options.ServerSideSessions.CookieSecure = false
	f.browser = &browser{inner: http.DefaultTransport}
	f.BrowserClient.SetTransport(f.browser)
	return f
}

// forget removes a cookie from the browser.
func (f *scene) forget(name string) {
	f.BrowserClient.RemoveCookie(f.TestServer.URL, name)
	f.browser.mu.Lock()
	defer f.browser.mu.Unlock()
	f.browser.drop(name)
}

// logout signs the user out at the logout page of the host.
func (f *scene) logout(t *testing.T) {
	t.Helper()
	response, err := f.BrowserClient.Get(f.TestServer.URL + integration_common.LogoutPage)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
}

// expireSession lets the session of subject expire an hour ago.
func (f *scene) expireSession(t *testing.T, subject string) {
	t.Helper()
	store := godi.GetRequired[sessionpkg.Store](f.Root)
	records, err := store.GetSessionsBySubjectID(context.Background(), subject)
	require.NoError(t, err)
	require.Len(t, records, 1)
	_, err = store.RenewSession(context.Background(), records[0].SessionID, records[0].Renewed, time.Now().Add(-time.Hour))
	require.NoError(t, err)
}

// parameters are those of an authorization request of client, changed by
// alternating names and values.
func parameters(client string, changes ...string) url.Values {
	types := map[string]string{implicitClient: "id_token", consentClient: "code", hybridClient: "code id_token token"}
	values := url.Values{
		"client_id":     {client},
		"response_type": {types[client]},
		"scope":         {"openid"},
		"redirect_uri":  {callback},
		"state":         {"state-1"},
		"nonce":         {"nonce-1"},
	}
	for i := 0; i < len(changes); i += 2 {
		values.Set(changes[i], changes[i+1])
	}
	return values
}

// authorize sends the request, follows the pages of the provider and returns
// the parameters of the response the client receives.
func (f *scene) authorize(t *testing.T, values url.Values) url.Values {
	t.Helper()
	f.BrowserClient.AllowAutoRedirect = false
	defer func() { f.BrowserClient.AllowAutoRedirect = true }()
	address := f.TestServer.URL + integration_common.AuthorizeEndpoint + "?" + values.Encode()
	for range 6 {
		response, err := f.BrowserClient.Get(address)
		require.NoError(t, err)
		_ = response.Body.Close()
		require.Equal(t, http.StatusFound, response.StatusCode)
		location, err := response.Location()
		require.NoError(t, err)
		if location.Host != strings.TrimPrefix(f.TestServer.URL, "http://") {
			got := location.Query()
			if !got.Has("state") {
				got, err = url.ParseQuery(location.Fragment)
				require.NoError(t, err)
			}
			require.Equal(t, "state-1", got.Get("state"))
			return got
		}
		require.NotEqual(t, integration_common.ErrorPage, location.Path)
		address = location.String()
	}
	t.Fatal("the authorization request does not return to the client")
	return nil
}

// sessionState authorizes the implicit client and returns the session_state
// it receives.
func (f *scene) sessionState(t *testing.T, changes ...string) string {
	t.Helper()
	response := f.authorize(t, parameters(implicitClient, changes...))
	require.Empty(t, response.Get("error"))
	require.NotEmpty(t, response.Get("session_state"))
	return response.Get("session_state")
}

// push sends the parameters to the pushed authorization request endpoint and
// returns those of the authorization request that uses them.
func (f *scene) push(t *testing.T, client string, values url.Values) url.Values {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+"/"+wicket.ProtocolRoutePathsPushedAuthorization, strings.NewReader(values.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(client, clientSecret)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusCreated, response.StatusCode)
	var pushed struct {
		RequestUri string `json:"request_uri"`
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&pushed))
	return url.Values{"client_id": {client}, "request_uri": {pushed.RequestUri}}
}

func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

// page is the check session page as the server serves it.
func (f *scene) page(t *testing.T) string {
	t.Helper()
	response, err := http.Get(f.TestServer.URL + integration_common.CheckSessionEndpoint)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return string(body)
}

// message is posted to the page: data, or undefined with noData, from another
// window unless from is "self" (the window of the page) or "none".
type message struct {
	data   any
	noData bool
	origin string
	from   string
}

func (m message) MarshalJSON() ([]byte, error) {
	fields := map[string]any{"origin": m.origin, "source": m.from}
	if !m.noData {
		fields["data"] = m.data
	}
	return json.Marshal(fields)
}

// visit opens the page in a frame, unless TopLevel is set, with the cookies
// its script reads, and posts the messages. StorageAccess is what the browser
// answers about storage access: "granted" (also when empty), "denied",
// "rejects", "throws", or "absent" for a browser without the interface.
type visit struct {
	Page          string    `json:"page"`
	Cookies       []string  `json:"cookies"`
	RejectCookies bool      `json:"rejectCookies"`
	StorageAccess string    `json:"storageAccess"`
	TopLevel      bool      `json:"topLevel"`
	Messages      []message `json:"messages"`
}

// answer is what the page did about one message.
type answer struct {
	Replies []struct {
		Status any    `json:"status"`
		Target string `json:"target"`
	} `json:"replies"`
	Reads   int `json:"reads"`
	Queries int `json:"queries"`
	Writes  int `json:"writes"`
	// Hashed is the number of characters the page hashed.
	Hashed int `json:"hashed"`
}

type outcome struct {
	Listeners []string `json:"listeners"`
	Loaded    struct {
		Writes  []string `json:"writes"`
		Cookies []string `json:"cookies"`
	} `json:"loaded"`
	Answers []answer `json:"answers"`
}

func requireNode(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("the page script was not executed: node is not on PATH, run the tests through mise exec")
	}
}

// open runs the script of the page for each visit.
func open(t *testing.T, visits ...visit) []outcome {
	t.Helper()
	input, err := json.Marshal(map[string]any{"scenarios": visits})
	require.NoError(t, err)
	command := exec.Command("node", "testdata/run_page.mjs")
	command.Stdin = bytes.NewReader(input)
	var out, problems bytes.Buffer
	command.Stdout, command.Stderr = &out, &problems
	require.NoError(t, command.Run(), "%s", &problems)
	var results struct {
		Results []outcome `json:"results"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &results))
	require.Len(t, results.Results, len(visits), "every visit has a result")
	for i, result := range results.Results {
		require.Len(t, result.Answers, len(visits[i].Messages), "every message has a result")
	}
	return results.Results
}

// status returns the one reply to a message from origin.
func (a answer) status(t *testing.T, origin string) string {
	t.Helper()
	require.Len(t, a.Replies, 1)
	require.Equal(t, origin, a.Replies[0].Target)
	text, ok := a.Replies[0].Status.(string)
	require.True(t, ok, "%T", a.Replies[0].Status)
	return text
}

// ask opens the page in the browser of the scene and asks about value.
func (f *scene) ask(t *testing.T, client, origin, value string) string {
	t.Helper()
	result := open(t, visit{
		Page:     f.page(t),
		Cookies:  f.browser.scriptCookies(),
		Messages: []message{{data: client + " " + value, origin: origin}},
	})[0]
	return result.Answers[0].status(t, origin)
}

func (f *scene) requireStatus(t *testing.T, want, value string) {
	t.Helper()
	require.Equal(t, want, f.ask(t, implicitClient, rpOrigin, value))
}
