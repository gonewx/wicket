// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	urlpkg "net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// logoutSetup chooses the assembly of a logoutHost. The zero value has data
// protection and server-side sessions on and nothing revoked.
type logoutSetup struct {
	unprotected    bool
	revoke         bool
	revokeOnline   bool
	sessionsOff    bool
	noCheckSession bool
}

// logoutHost is a host with the relying parties rp1 and rp2 and, next to the
// pipeline, pages that use the logout context in different orders.
type logoutHost struct {
	*integration_common.WicketPipeline
	parties  map[string]*relyingParty
	clients  *switchableClientStore
	sessions *failingReadSessionStore
	logs     *lockedBuffer
	pages    *httptest.Server

	// request and err are what the last page got from GetLogoutContext.
	request *messages.LogoutRequest
	err     error
}

// lockedBuffer is a log buffer several requests may write to.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

// lines returns the log lines that contain text and forgets the log.
func (b *lockedBuffer) lines(text string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []string
	for _, line := range strings.Split(b.buffer.String(), "\n") {
		if strings.Contains(line, text) {
			found = append(found, line)
		}
	}
	b.buffer.Reset()
	return found
}

// switchableClientStore fails its reads while failing is set.
type switchableClientStore struct {
	*storage_memory.MemoryClientStore
	failing atomic.Bool
}

func (s *switchableClientStore) FindClientById(ctx context.Context, id string) (*storage_models.Client, error) {
	if s.failing.Load() {
		return nil, errors.New("client store unavailable for " + id)
	}
	return s.MemoryClientStore.FindClientById(ctx, id)
}

const registeredQueryRedirect = "https://rp1/signed-out?tenant=1"

func signedOutPage(id string) string { return "https://" + id + "/signed-out" }

func newLogoutHost(t *testing.T, setup logoutSetup) *logoutHost {
	t.Helper()
	h := &logoutHost{
		WicketPipeline: integration_common.NewWicketPipeline(),
		parties:        map[string]*relyingParty{},
		sessions:       &failingReadSessionStore{Store: sessionpkg.NewMemoryStore(nil)},
		logs:           &lockedBuffer{},
	}
	var clients []*storage_models.Client
	for _, id := range []string{"rp1", "rp2"} {
		h.parties[id] = newRelyingParty(t, http.StatusOK)
		client := notifiedClient(id, h.parties[id])
		client.ClientName = "Relying Party " + id
		client.PostLogoutRedirectUris = []string{signedOutPage(id)}
		clients = append(clients, client)
	}
	clients[0].PostLogoutRedirectUris = append(clients[0].PostLogoutRedirectUris, registeredQueryRedirect)
	memory, err := storage_memory.NewMemoryClientStore(clients)
	require.NoError(t, err)
	h.clients = &switchableClientStore{MemoryClientStore: memory}
	h.ClientStore = h.clients

	cfg := h.Root.ServerConfig()
	cfg.SetSessionStore(h.sessions)
	if !setup.unprotected {
		protectMessages(h.WicketPipeline)
	}
	if setup.revoke {
		cfg.SetRevokeGrantsOnSessionSubjectChange(true)
		cfg.SetSessionCookieDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	}
	cfg.SetRevokeOnlineRefreshTokensOnLogout(setup.revokeOnline)
	h.IdentityScopes = append(h.IdentityScopes, storage_models.IdentityResourcesOpenId())
	h.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	h.Initialize()
	t.Cleanup(h.TestServer.Close)
	cfg.SetLogger(slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	h.Options.ServerSideSessions.Enabled = !setup.sessionsOff
	h.Options.ServerSideSessions.CookieSecure = false
	h.Options.Endpoints.EnableCheckSessionEndpoint = !setup.noCheckSession

	readContext := func(w http.ResponseWriter, r *http.Request) {
		interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
		h.request, h.err = interaction.GetLogoutContext(r.Context(), r.URL.Query().Get("logoutId"))
	}
	signOut := func(w http.ResponseWriter, r *http.Request) {
		if err := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context())).SignOut(r, w, "", nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}
	pages := http.NewServeMux()
	for path, steps := range map[string][]http.HandlerFunc{
		"/context":               {readContext},
		"/sign-out":              {signOut},
		"/context-then-sign-out": {readContext, signOut},
		"/sign-out-then-context": {signOut, readContext},
	} {
		pages.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			for _, step := range steps {
				step(w, r)
			}
		})
	}
	pages.Handle("/logout", logoutHandler())
	h.pages = newHostServer(t, h.WicketPipeline, h.Server.UseWicket()(pages))
	return h
}

// signInTo signs the user in to the client id and returns its identity token.
func (h *logoutHost) signInTo(t *testing.T, id string) string {
	t.Helper()
	return issueIdentityToken(t, h.WicketPipeline, id)
}

func (h *logoutHost) login(t *testing.T, subject string) {
	t.Helper()
	require.NoError(t, h.Login(subject))
}

// inNewBrowser runs steps in a browser of its own.
func (h *logoutHost) inNewBrowser(steps func()) {
	former := h.BrowserClient
	defer func() { h.BrowserClient = former }()
	useNewBrowser(h.WicketPipeline)
	steps()
}

func hintFor(id, idToken string) urlpkg.Values {
	return urlpkg.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {signedOutPage(id)}, "state": {"s 1"}}
}

func returnAddress(id string) string { return signedOutPage(id) + "?state=s+1" }

// send makes a request to the end-session endpoint and returns the logout id
// the browser is sent to the logout page with.
type send func(t *testing.T, h *logoutHost, values urlpkg.Values) string

// sendGet is a link followed on the page of a relying party: a browser sends
// Lax cookies with it.
func sendGet(t *testing.T, h *logoutHost, values urlpkg.Values) string {
	t.Helper()
	h.BrowserClient.AllowAutoRedirect = false
	defer func() { h.BrowserClient.AllowAutoRedirect = true }()
	response, err := h.BrowserClient.Get(h.TestServer.URL + integration_common.EndSessionEndpoint + "?" + values.Encode())
	require.NoError(t, err)
	return logoutId(t, response)
}

// sendCrossSitePost is a form another site submits: the browser holds the
// authentication cookie back, but sends the session cookie, which is written
// with SameSite=None.
func sendCrossSitePost(t *testing.T, h *logoutHost, values urlpkg.Values) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, h.TestServer.URL+integration_common.EndSessionEndpoint, strings.NewReader(values.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie := h.BrowserClient.GetCookie(h.TestServer.URL, sessionCookieName(h.WicketPipeline)); cookie != nil {
		request.AddCookie(cookie)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	require.NoError(t, err)
	require.Empty(t, response.Cookies(), "a request without a user leaves the cookies alone")
	return logoutId(t, response)
}

var sends = map[string]send{"GET": sendGet, "cross-site POST": sendCrossSitePost}

func logoutId(t *testing.T, response *http.Response) string {
	t.Helper()
	_ = response.Body.Close()
	location, err := response.Location()
	require.NoError(t, err)
	require.Equal(t, wicket.UIConstantsDefaultRoutePathsLogout, location.Path)
	return location.Query().Get("logoutId")
}

// open loads a page of the host with a logout id and returns the logout
// context the page got.
func (h *logoutHost) open(t *testing.T, page, logoutId string) *messages.LogoutRequest {
	t.Helper()
	h.request, h.err = nil, nil
	response, err := h.BrowserClient.Get(h.pages.URL + page + "?logoutId=" + urlpkg.QueryEscape(logoutId))
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	return h.request
}

// signedIn reports whether the browser still has a signed-in user.
func (h *logoutHost) signedIn() bool {
	return h.BrowserClient.GetCookie(h.TestServer.URL, wicket.DefaultCookieAuthenticationScheme) != nil
}

// requireNotifiedOnce loads the sign-out iframe of request and asserts that
// exactly the relying parties ids were told, once per channel, that the
// session sid ended.
func (h *logoutHost) requireNotifiedOnce(t *testing.T, request *messages.LogoutRequest, sid string, ids ...string) {
	t.Helper()
	require.Equal(t, sid, request.SessionId)
	require.ElementsMatch(t, ids, request.ClientIds)
	told := map[string]*relyingParty{}
	for _, id := range ids {
		told[id] = h.parties[id]
	}
	requireNotified(t, h.WicketPipeline, h.frame(t, request.SignOutIFrameUrl), sid, told)
	for id, party := range h.parties {
		if told[id] == nil {
			require.Empty(t, party.received(), "%s is not notified", id)
		}
	}
}

// frame moves the address of a sign-out iframe from the server of the host
// pages to the server that issued the identity tokens: the two differ in the
// port, and the issuer follows the address.
func (h *logoutHost) frame(t *testing.T, address string) string {
	t.Helper()
	path, found := strings.CutPrefix(address, h.pages.URL)
	require.True(t, found, "sign-out iframe %q", address)
	return h.TestServer.URL + path
}

func (h *logoutHost) requireNobodyNotified(t *testing.T) {
	t.Helper()
	for id, party := range h.parties {
		require.Empty(t, party.received(), "%s is not notified", id)
	}
}

func requireAsks(t *testing.T, request *messages.LogoutRequest) {
	t.Helper()
	require.NotNil(t, request)
	require.True(t, request.ShowSignoutPrompt(), "the user is asked")
}

// requireNothingOfTheMessage asserts that request asks the user and says
// nothing about a client.
func requireNothingOfTheMessage(t *testing.T, request *messages.LogoutRequest) {
	t.Helper()
	requireAsks(t, request)
	require.Empty(t, request.ClientName)
	require.Empty(t, request.PostLogoutRedirectUri)
	require.Empty(t, request.Parameters)
}

// forEachAssembly runs test with data protection on and off.
func forEachAssembly(t *testing.T, test func(t *testing.T, h *logoutHost, protected bool)) {
	t.Helper()
	for _, protected := range []bool{true, false} {
		t.Run(fmt.Sprintf("data protection %t", protected), func(t *testing.T) {
			test(t, newLogoutHost(t, logoutSetup{unprotected: !protected}), protected)
		})
	}
}

// writeLogoutMessage writes a message through the message store of the container.
func writeLogoutMessage(t *testing.T, h *logoutHost, message *messages.LogoutMessage) string {
	t.Helper()
	handle, err := h.Root.NewMessageStore_messages_LogoutMessage().Write(context.Background(), messages.NewMessageWithCreated(message, now(h.WicketPipeline).Unix()))
	require.NoError(t, err)
	return handle
}

// writeRaw protects text as the message stores of the container do.
func writeRaw(t *testing.T, h *logoutHost, text string) string {
	t.Helper()
	protector := h.Root.DataProtectionProvider().Create(storage_impl.ProtectedDataMessageStorePurpose)
	return base64.URLEncoding.EncodeToString(protector.Protect([]byte(text)))
}

func TestErrorHandleIsNotALogoutMessage(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		errorId, err := h.Root.NewMessageStore_messages_ErrorMessage().Write(context.Background(), messages.NewMessageWithCreated(&messages.ErrorMessage{
			ClientId: "rp1", Error: "invalid_request", RedirectUri: signedOutPage("rp1"),
		}, now(h.WicketPipeline).Unix()))
		require.NoError(t, err)

		request := h.open(t, "/context", errorId)

		require.NoError(t, h.err)
		requireNothingOfTheMessage(t, request)

		// Nor is a logout message the content of an error page.
		interaction := h.Root.NewInteractionService()
		failure, err := interaction.GetErrorContext(context.Background(), sendGet(t, h, hintFor("rp1", h.signInTo(t, "rp1"))))
		require.NoError(t, err)
		require.Equal(t, messages.NewErrorMessage(), failure)
		failure, err = interaction.GetErrorContext(context.Background(), errorId)
		require.NoError(t, err)
		require.Equal(t, "invalid_request", failure.Error)
	})
}

func TestLogoutHandleIsNotAnEndSessionHandle(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		handle := sendGet(t, h, hintFor("rp1", h.signInTo(t, "rp1")))
		require.NotEmpty(t, handle)

		response, err := h.BrowserClient.Get(callbackUrl(h.WicketPipeline, handle))
		require.NoError(t, err)
		_ = response.Body.Close()

		require.Equal(t, http.StatusBadRequest, response.StatusCode)
		h.requireNobodyNotified(t)
	})
}

func TestEndSessionHandleIsNotRenewedByTheLogoutPage(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp1"))
		for name, age := range map[string]time.Duration{"new": 0, "older than the callback accepts": 301 * time.Second} {
			frame, err := urlpkg.Parse(publishLogoutContext(t, h.WicketPipeline, now(h.WicketPipeline).Add(-age), sid, "rp1"))
			require.NoError(t, err)
			h.inNewBrowser(func() {
				request := h.open(t, "/context", frame.Query().Get("endSessionId"))
				require.NoError(t, h.err, name)
				requireNothingOfTheMessage(t, request)
				require.Empty(t, request.SignOutIFrameUrl, name)

				h.login(t, "alice")
				request = h.open(t, "/context", frame.Query().Get("endSessionId"))
				requireNothingOfTheMessage(t, request)
				require.Empty(t, request.SignOutIFrameUrl, name)
			})
		}
		h.requireNobodyNotified(t)
	})
}

// Messages written before the types were introduced may be of any kind.
func TestUntypedLogoutMessageIsIgnored(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp1"))
		created := now(h.WicketPipeline).Unix()
		message := func(kind string) string {
			return fmt.Sprintf(`{"Created":%d,"Data":{%s"ClientId":"rp1","ClientName":"n","PostLogoutRedirectUri":%q,"SubjectId":"bob","SessionId":%q,"ClientIds":["rp1"]}}`,
				created, kind, signedOutPage("rp1"), sid)
		}

		typed := h.open(t, "/context", writeRaw(t, h, message(`"MessageType":"logout",`)))
		require.Equal(t, protected, !typed.ShowSignoutPrompt(), "the message is valid but for its type")
		require.Equal(t, signedOutPage("rp1"), typed.PostLogoutRedirectUri)

		request := h.open(t, "/context", writeRaw(t, h, message("")))
		require.NoError(t, h.err)
		requireNothingOfTheMessage(t, request)
		require.Equal(t, sid, request.SessionId, "the current session is still notified")

		h.inNewBrowser(func() {
			require.Empty(t, h.open(t, "/context", writeRaw(t, h, message(""))).SignOutIFrameUrl, "nobody else can use it")
		})

		response, err := h.BrowserClient.Get(callbackUrl(h.WicketPipeline, writeRaw(t, h, message(""))))
		require.NoError(t, err)
		_ = response.Body.Close()
		require.Equal(t, http.StatusBadRequest, response.StatusCode, "nor is it a notification")
		h.requireNobodyNotified(t)

		failure, err := h.Root.NewInteractionService().GetErrorContext(context.Background(), writeRaw(t, h, message("")))
		require.NoError(t, err)
		require.Equal(t, messages.NewErrorMessage(), failure, "nor an error")
	})
}

func TestLogoutMessageOfAnotherUserIsIgnored(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		var handle string
		h.inNewBrowser(func() {
			h.login(t, "alice")
			handle = sendGet(t, h, hintFor("rp1", h.signInTo(t, "rp1")))
			require.Equal(t, protected, !h.open(t, "/context", handle).ShowSignoutPrompt())
		})
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp2"))

		request := h.open(t, "/context-then-sign-out", handle)

		require.NoError(t, h.err)
		requireNothingOfTheMessage(t, request)
		require.Equal(t, "bob", request.SubjectId)
		h.requireNotifiedOnce(t, request, sid, "rp2")
	})
}

func TestLogoutMessageOfAnotherSessionIsIgnored(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		var handle string
		h.inNewBrowser(func() {
			h.login(t, "bob")
			handle = sendGet(t, h, hintFor("rp1", h.signInTo(t, "rp1")))
		})
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp2"))

		request := h.open(t, "/context-then-sign-out", handle)

		requireNothingOfTheMessage(t, request)
		h.requireNotifiedOnce(t, request, sid, "rp2")
	})
}

func TestCrossSitePostWithForeignHintAsksTheUser(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		var foreign string
		h.inNewBrowser(func() {
			h.login(t, "alice")
			foreign = h.signInTo(t, "rp1")
		})
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp2"))

		request := h.open(t, "/context", sendCrossSitePost(t, h, hintFor("rp1", foreign)))

		requireNothingOfTheMessage(t, request)
		require.Equal(t, sid, request.SessionId)
		require.True(t, h.signedIn())
		h.requireNobodyNotified(t)
	})
}

func TestCrossSitePostWithOwnHintSignsOut(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		h.signInTo(t, "rp2")
		_, sid := identityClaims(t, idToken)

		request := h.open(t, "/context-then-sign-out", sendCrossSitePost(t, h, hintFor("rp1", idToken)))

		require.Equal(t, protected, !request.ShowSignoutPrompt())
		require.Equal(t, "Relying Party rp1", request.ClientName)
		require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
		h.requireNotifiedOnce(t, request, sid, "rp1", "rp2")
	})
}

func TestLogoutPageWithoutVisibleUserAsks(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		for name, request := range sends {
			handle := request(t, h, hintFor("rp1", idToken))
			h.inNewBrowser(func() {
				got := h.open(t, "/context", handle)
				requireAsks(t, got)
				require.Equal(t, "Relying Party rp1", got.ClientName, name)
				require.Equal(t, returnAddress("rp1"), got.PostLogoutRedirectUri, name)
			})
		}
	})
}

// Without server-side sessions no session is compared, so nothing but the
// missing user makes the page ask.
func TestLogoutPageWithoutVisibleUserAsksWithoutSessions(t *testing.T) {
	for how, request := range sends {
		t.Run(how, func(t *testing.T) {
			h := newLogoutHost(t, logoutSetup{sessionsOff: true})
			h.login(t, "bob")
			handle := request(t, h, hintFor("rp1", h.signInTo(t, "rp1")))
			require.False(t, h.open(t, "/context", handle).ShowSignoutPrompt(), "the user is visible")
			h.inNewBrowser(func() {
				got := h.open(t, "/context", handle)
				requireAsks(t, got)
				require.Equal(t, "Relying Party rp1", got.ClientName)
				require.Equal(t, returnAddress("rp1"), got.PostLogoutRedirectUri)
			})
		})
	}
}

func TestUnprotectedMessagesAlwaysAsk(t *testing.T) {
	for name, request := range sends {
		t.Run(name, func(t *testing.T) {
			h := newLogoutHost(t, logoutSetup{unprotected: true})
			h.login(t, "bob")
			idToken := h.signInTo(t, "rp1")
			_, sid := identityClaims(t, idToken)
			handle := request(t, h, hintFor("rp1", idToken))

			asked := h.open(t, "/context", handle)
			requireAsks(t, asked)
			require.Equal(t, "Relying Party rp1", asked.ClientName)

			confirmed := h.open(t, "/context-then-sign-out", handle)
			require.Equal(t, returnAddress("rp1"), confirmed.PostLogoutRedirectUri)
			h.requireNotifiedOnce(t, confirmed, sid, "rp1")
		})
	}
}

func TestUnregisteredPostLogoutRedirectIsDropped(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp1"))
		for _, address := range []string{"https://elsewhere/", signedOutPage("rp2"), signedOutPage("rp1") + "?state=x"} {
			request := h.open(t, "/context", writeLogoutMessage(t, h, &messages.LogoutMessage{
				ClientId: "rp1", ClientName: "Someone else", PostLogoutRedirectUri: address,
				SubjectId: "bob", SessionId: sid, ClientIds: []string{"rp1"},
			}))
			require.Equal(t, protected, !request.ShowSignoutPrompt())
			require.Equal(t, "Relying Party rp1", request.ClientName)
			require.Empty(t, request.PostLogoutRedirectUri)
		}
	})
}

func TestPostLogoutRedirectWithQueryKeepsState(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		values := hintFor("rp1", h.signInTo(t, "rp1"))
		values.Set("post_logout_redirect_uri", registeredQueryRedirect)
		for name, request := range sends {
			got, err := urlpkg.Parse(h.open(t, "/context", request(t, h, values)).PostLogoutRedirectUri)
			require.NoError(t, err)
			require.Equal(t, urlpkg.Values{"tenant": {"1"}, "state": {"s 1"}}, got.Query(), name)
			require.Equal(t, "/signed-out", got.Path)
		}
	})
}

func TestStateIsNotLeftInTheParameters(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		values := hintFor("rp1", h.signInTo(t, "rp1"))
		values.Set("post_logout_redirect_uri", "https://elsewhere/")
		values.Set("custom", "kept")
		for name, request := range sends {
			got := h.open(t, "/context", request(t, h, values))
			require.Equal(t, "Relying Party rp1", got.ClientName, name)
			require.Empty(t, got.PostLogoutRedirectUri, name)
			require.Equal(t, urlpkg.Values{"custom": {"kept"}}, got.Parameters, name)
		}
	})
}

func TestLogoutPageSurvivesClientStoreFailure(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		_, sid := identityClaims(t, idToken)
		handle := sendGet(t, h, hintFor("rp1", idToken))
		h.clients.failing.Store(true)

		request := h.open(t, "/context-then-sign-out", handle)

		require.NoError(t, h.err)
		requireAsks(t, request)
		require.Empty(t, request.ClientName)
		require.Empty(t, request.PostLogoutRedirectUri)
		h.clients.failing.Store(false)
		h.requireNotifiedOnce(t, request, sid, "rp1")
	})
}

func TestSignOutNotifiesClientsAddedWhileWaiting(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		_, sid := identityClaims(t, idToken)
		handle := sendGet(t, h, hintFor("rp1", idToken))
		require.Equal(t, []string{"rp1"}, h.open(t, "/context", handle).ClientIds)

		h.signInTo(t, "rp2")

		h.requireNotifiedOnce(t, h.open(t, "/context-then-sign-out", handle), sid, "rp1", "rp2")
	})
}

func TestSignOutNotifiesWithoutLogoutMessage(t *testing.T) {
	for name, handle := range map[string]send{
		"no hint": func(t *testing.T, h *logoutHost, _ urlpkg.Values) string {
			return sendGet(t, h, urlpkg.Values{})
		},
		"no hint, cross-site POST": func(t *testing.T, h *logoutHost, _ urlpkg.Values) string {
			return sendCrossSitePost(t, h, urlpkg.Values{})
		},
		"invalid hint": func(t *testing.T, h *logoutHost, hint urlpkg.Values) string {
			hint.Set("id_token_hint", "not-a-token")
			return sendGet(t, h, hint)
		},
		"invalid hint, cross-site POST": func(t *testing.T, h *logoutHost, hint urlpkg.Values) string {
			hint.Set("id_token_hint", "not-a-token")
			return sendCrossSitePost(t, h, hint)
		},
		"logout page opened directly": func(*testing.T, *logoutHost, urlpkg.Values) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
				h.login(t, "bob")
				idToken := h.signInTo(t, "rp1")
				_, sid := identityClaims(t, idToken)

				request := h.open(t, "/context-then-sign-out", handle(t, h, hintFor("rp1", idToken)))

				require.NoError(t, h.err)
				requireAsks(t, request)
				require.Empty(t, request.PostLogoutRedirectUri)
				h.requireNotifiedOnce(t, request, sid, "rp1")
			})
		})
	}
}

func TestLogoutPageDuringSessionStoreFailure(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		var foreign string
		h.inNewBrowser(func() {
			h.login(t, "bob")
			foreign = sendGet(t, h, hintFor("rp2", h.signInTo(t, "rp2")))
		})
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		_, sid := identityClaims(t, idToken)
		own := sendGet(t, h, hintFor("rp1", idToken))

		h.sessions.failing.Store(true)
		request := h.open(t, "/context", foreign)
		requireNothingOfTheMessage(t, request)
		require.Empty(t, request.SignOutIFrameUrl, "another session is not notified")

		request = h.open(t, "/context-then-sign-out", own)
		require.Equal(t, protected, !request.ShowSignoutPrompt())
		require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
		h.sessions.failing.Store(false)
		h.requireNotifiedOnce(t, request, sid, "rp1")
	})
}

func TestUnreadableLogoutHandleStillGivesAContext(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp1"))

		h.open(t, "/context", "not a handle")
		require.Error(t, h.err)

		request := h.open(t, "/context-then-sign-out", base64.URLEncoding.EncodeToString([]byte("sealed with another key")))
		require.Error(t, h.err)
		requireNothingOfTheMessage(t, request)
		h.requireNotifiedOnce(t, request, sid, "rp1")
	})
}

func TestLogoutMessageWithNullData(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		handle := writeRaw(t, h, fmt.Sprintf(`{"Created":%d,"Data":null}`, now(h.WicketPipeline).Unix()))
		requireNothingOfTheMessage(t, h.open(t, "/context", handle))
		require.NoError(t, h.err)

		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp1"))
		request := h.open(t, "/context-then-sign-out", handle)
		require.NoError(t, h.err)
		requireNothingOfTheMessage(t, request)
		h.requireNotifiedOnce(t, request, sid, "rp1")
	})
}

// forEachHint runs test with data protection on, with the session cookie
// plain and protected, and with the hint sent both ways.
func forEachHint(t *testing.T, test func(t *testing.T, h *logoutHost, send send)) {
	t.Helper()
	for _, revoke := range []bool{false, true} {
		for name, request := range sends {
			t.Run(fmt.Sprintf("revocation %t, %s", revoke, name), func(t *testing.T) {
				test(t, newLogoutHost(t, logoutSetup{revoke: revoke}), request)
			})
		}
	}
}

func TestHintOfAnEndedSessionAsks(t *testing.T) {
	forEachHint(t, func(t *testing.T, h *logoutHost, send send) {
		h.login(t, "bob")
		former := h.signInTo(t, "rp1")
		h.open(t, "/sign-out", "")
		h.login(t, "bob")
		_, sid := identityClaims(t, h.signInTo(t, "rp2"))
		handle := send(t, h, hintFor("rp1", former))

		requireAsks(t, h.open(t, "/context", handle))
		require.True(t, h.signedIn())

		request := h.open(t, "/context-then-sign-out", handle)
		require.Equal(t, "Relying Party rp1", request.ClientName)
		require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
		h.requireNotifiedOnce(t, request, sid, "rp2")
	})
}

func TestHintOfTheContinuedSessionSignsOut(t *testing.T) {
	forEachHint(t, func(t *testing.T, h *logoutHost, send send) {
		h.login(t, "bob")
		former := h.signInTo(t, "rp1")
		_, sid := identityClaims(t, former)
		h.login(t, "bob")
		h.signInTo(t, "rp2")

		request := h.open(t, "/context-then-sign-out", send(t, h, hintFor("rp1", former)))

		require.False(t, request.ShowSignoutPrompt())
		require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
		h.requireNotifiedOnce(t, request, sid, "rp1", "rp2")
	})
}

// withoutClaim signs the claims of a genuine identity token, but for one,
// with the key of the server.
func withoutClaim(t *testing.T, h *logoutHost, idToken, claim string) string {
	t.Helper()
	credential, err := h.SigningCredentialStores[0].GetSigningCredentials(context.Background())
	require.NoError(t, err)
	token, err := jwt.ParseInsecure([]byte(idToken))
	require.NoError(t, err)
	require.NoError(t, token.Remove(claim))
	key, err := jwk.Import(credential.Key)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, credential.Kid))
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func TestHintWithoutSessionId(t *testing.T) {
	for name, tc := range map[string]struct {
		setup logoutSetup
		asks  bool
	}{
		"sid is issued":                    {asks: true},
		"sid is issued, revocation on":     {setup: logoutSetup{revoke: true}, asks: true},
		"check session endpoint off":       {setup: logoutSetup{noCheckSession: true}},
		"server-side sessions off":         {setup: logoutSetup{sessionsOff: true}},
		"neither sessions nor the session": {setup: logoutSetup{sessionsOff: true, noCheckSession: true}},
	} {
		for how, request := range sends {
			t.Run(name+", "+how, func(t *testing.T) {
				h := newLogoutHost(t, tc.setup)
				h.login(t, "bob")
				hint := withoutClaim(t, h, h.signInTo(t, "rp1"), "sid")

				got := h.open(t, "/context", request(t, h, hintFor("rp1", hint)))

				require.Equal(t, tc.asks, got.ShowSignoutPrompt())
				require.Equal(t, "Relying Party rp1", got.ClientName)
				require.Equal(t, returnAddress("rp1"), got.PostLogoutRedirectUri)
			})
		}
	}
}

// A hint that names no user cannot belong to the user who is signed in.
func TestHintWithoutSubjectAsks(t *testing.T) {
	for _, sessionsOff := range []bool{false, true} {
		for how, request := range sends {
			t.Run(fmt.Sprintf("sessions off %t, %s", sessionsOff, how), func(t *testing.T) {
				h := newLogoutHost(t, logoutSetup{sessionsOff: sessionsOff})
				h.login(t, "bob")
				hint := withoutClaim(t, h, h.signInTo(t, "rp1"), "sub")
				requireAsks(t, h.open(t, "/context", request(t, h, hintFor("rp1", hint))))
			})
		}
	}
}

func TestHintSessionIdAfterSessionsWereSwitchedOff(t *testing.T) {
	for how, request := range sends {
		t.Run(how, func(t *testing.T) {
			h := newLogoutHost(t, logoutSetup{})
			h.login(t, "bob")
			hint := h.signInTo(t, "rp1")
			identityClaims(t, hint)
			h.Options.ServerSideSessions.Enabled = false

			got := h.open(t, "/context", request(t, h, hintFor("rp1", hint)))

			requireAsks(t, got)
			require.Equal(t, "Relying Party rp1", got.ClientName)
			require.Equal(t, returnAddress("rp1"), got.PostLogoutRedirectUri)
		})
	}
}

func TestRequestParameterDoesNotReplaceTheHintSessionId(t *testing.T) {
	forEachHint(t, func(t *testing.T, h *logoutHost, send send) {
		h.login(t, "bob")
		former := h.signInTo(t, "rp1")
		h.open(t, "/sign-out", "")
		h.login(t, "bob")
		current := h.signInTo(t, "rp2")
		_, sid := identityClaims(t, current)

		values := hintFor("rp1", former)
		values["id_token_hint_sid"] = []string{sid, sid}
		values.Set("custom", "kept")
		request := h.open(t, "/context", send(t, h, values))
		requireAsks(t, request)
		require.Equal(t, urlpkg.Values{"custom": {"kept"}}, request.Parameters)

		values = hintFor("rp2", current)
		values.Set("id_token_hint_sid", "another-session")
		request = h.open(t, "/context", send(t, h, values))
		require.False(t, request.ShowSignoutPrompt())
		require.Empty(t, request.Parameters)

		request = h.open(t, "/context", sendGet(t, h, urlpkg.Values{"id_token_hint_sid": {sid}}))
		requireAsks(t, request)
		require.Empty(t, request.Parameters)
	})
}

func TestLogoutContextAfterSignOutInTheSameRequest(t *testing.T) {
	for _, setup := range []logoutSetup{{}, {revoke: true}, {unprotected: true}, {unprotected: true, revoke: true}} {
		for _, withMessage := range []bool{true, false} {
			t.Run(fmt.Sprintf("%+v, message %t", setup, withMessage), func(t *testing.T) {
				h := newLogoutHost(t, setup)
				h.login(t, "bob")
				idToken := h.signInTo(t, "rp1")
				_, sid := identityClaims(t, idToken)
				handle := ""
				if withMessage {
					handle = sendGet(t, h, hintFor("rp1", idToken))
				}
				h.signInTo(t, "rp2")

				request := h.open(t, "/sign-out-then-context", handle)

				require.NoError(t, h.err)
				require.False(t, h.signedIn())
				require.Nil(t, h.BrowserClient.GetCookie(h.TestServer.URL, sessionCookieName(h.WicketPipeline)), "the session cookie stays cleared")
				if withMessage {
					require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
				}
				h.requireNotifiedOnce(t, request, sid, "rp1", "rp2")
			})
		}
	}
}

func TestLogoutContextAfterSignOutIgnoresOtherSessions(t *testing.T) {
	for _, subject := range []string{"bob", "alice"} {
		t.Run("the session of "+subject, func(t *testing.T) {
			forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
				var foreign string
				h.inNewBrowser(func() {
					h.login(t, subject)
					foreign = sendGet(t, h, hintFor("rp2", h.signInTo(t, "rp2")))
				})
				h.login(t, "bob")
				_, sid := identityClaims(t, h.signInTo(t, "rp1"))

				request := h.open(t, "/sign-out-then-context", foreign)

				requireNothingOfTheMessage(t, request)
				h.requireNotifiedOnce(t, request, sid, "rp1")
			})
		})
	}
}

const missingSessionLog = "the logout request names no session"

func TestLogoutContextLogsAMissingSession(t *testing.T) {
	forEachAssembly(t, func(t *testing.T, h *logoutHost, protected bool) {
		h.login(t, "bob")
		idToken := h.signInTo(t, "rp1")
		_, sid := identityClaims(t, idToken)
		withSession := sendGet(t, h, hintFor("rp1", idToken))
		withoutSession := sendCrossSitePost(t, h, hintFor("rp1", idToken))
		h.logs.lines("")

		h.open(t, "/context", withoutSession)
		require.Empty(t, h.logs.lines(missingSessionLog), "a user is signed in")
		h.open(t, "/sign-out", "")

		request := h.open(t, "/context", withoutSession)
		require.Empty(t, request.SignOutIFrameUrl)
		lines := h.logs.lines(missingSessionLog)
		require.Len(t, lines, 1)
		require.Contains(t, lines[0], "level=INFO")
		require.Contains(t, lines[0], "clientId=rp1")
		require.NotContains(t, lines[0], "bob")
		require.NotContains(t, lines[0], sid)

		request = h.open(t, "/context", withSession)
		require.Equal(t, sid, request.SessionId, "the message still names the session")
		h.open(t, "/context", "")
		require.Empty(t, h.logs.lines(missingSessionLog))
	})
}

func TestSessionLostWhileConfirming(t *testing.T) {
	for _, setup := range []logoutSetup{{}, {revoke: true}, {unprotected: true}, {unprotected: true, revoke: true}} {
		t.Run(fmt.Sprintf("%+v", setup), func(t *testing.T) {
			h := newLogoutHost(t, setup)
			h.login(t, "bob")
			idToken := h.signInTo(t, "rp1")
			_, sid := identityClaims(t, idToken)
			handle := sendGet(t, h, hintFor("rp1", idToken))
			require.NoError(t, h.sessions.DeleteSession(context.Background(), sid))
			h.open(t, "/context", handle)
			require.Nil(t, h.BrowserClient.GetCookie(h.TestServer.URL, sessionCookieName(h.WicketPipeline)), "the lost session is dropped")

			request := h.open(t, "/context", handle)

			require.NoError(t, h.err)
			requireAsks(t, request)
			require.Equal(t, "Relying Party rp1", request.ClientName)
			require.Equal(t, returnAddress("rp1"), request.PostLogoutRedirectUri)
			require.Empty(t, request.SignOutIFrameUrl)
		})
	}
}

func TestSignOutRevokesOnlineRefreshTokensAfterCrossSitePost(t *testing.T) {
	for _, unprotected := range []bool{false, true} {
		t.Run(fmt.Sprintf("data protection %t", !unprotected), func(t *testing.T) {
			h := newLogoutHost(t, logoutSetup{unprotected: unprotected, revokeOnline: true})
			h.login(t, "bob")
			idToken := h.signInTo(t, "rp1")
			_, sid := identityClaims(t, idToken)
			seedRefreshTokens(t, h.WicketPipeline, sid)

			request := h.open(t, "/context-then-sign-out", sendCrossSitePost(t, h, hintFor("rp1", idToken)))

			h.requireNotifiedOnce(t, request, sid, "rp1")
			requireRefreshTokens(t, h.WicketPipeline, revokedAtLogout, keptAtLogout)
		})
	}
}

// page loads the documented logout page and returns its status and text.
func (h *logoutHost) page(t *testing.T, method, logoutId string, header http.Header) (int, string) {
	t.Helper()
	request, err := http.NewRequest(method, h.pages.URL+"/logout?logoutId="+urlpkg.QueryEscape(logoutId), nil)
	require.NoError(t, err)
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := h.BrowserClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode, html.UnescapeString(string(body))
}

func TestConfirmedPostSignsOutWithoutDataProtection(t *testing.T) {
	h := newLogoutHost(t, logoutSetup{unprotected: true})
	h.login(t, "bob")
	idToken := h.signInTo(t, "rp1")
	_, sid := identityClaims(t, idToken)
	handle := sendGet(t, h, hintFor("rp1", idToken))

	status, text := h.page(t, http.MethodGet, handle, nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, text, "<form")
	require.NotContains(t, text, "<iframe")
	require.True(t, h.signedIn())

	status, _ = h.page(t, http.MethodPost, handle, http.Header{"Sec-Fetch-Site": {"cross-site"}, "Origin": {"https://elsewhere"}})
	require.Equal(t, http.StatusForbidden, status, "another site cannot confirm")
	require.True(t, h.signedIn())

	status, text = h.page(t, http.MethodPost, handle, http.Header{"Sec-Fetch-Site": {"same-origin"}})
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, text, "<form", "the user is not asked again")
	require.Contains(t, text, returnAddress("rp1"))
	require.False(t, h.signedIn())
	_, frame, found := strings.Cut(text, `<iframe hidden src="`)
	require.True(t, found, text)
	frame, _, _ = strings.Cut(frame, `"`)
	requireNotified(t, h.WicketPipeline, h.frame(t, frame), sid, map[string]*relyingParty{"rp1": h.parties["rp1"]})
}

func TestLogoutPageSignsOutWithoutQuestionWithDataProtection(t *testing.T) {
	h := newLogoutHost(t, logoutSetup{})
	h.login(t, "bob")
	handle := sendGet(t, h, hintFor("rp1", h.signInTo(t, "rp1")))

	status, text := h.page(t, http.MethodGet, handle, nil)

	require.Equal(t, http.StatusOK, status)
	require.Contains(t, text, "<iframe")
	require.False(t, h.signedIn())
}

// The handles an earlier version reads: it knows none of the new fields.
func TestNewLogoutMessageKeepsTheFieldsOfEarlierVersions(t *testing.T) {
	h := newLogoutHost(t, logoutSetup{unprotected: true})
	h.login(t, "bob")
	idToken := h.signInTo(t, "rp1")
	_, sid := identityClaims(t, idToken)
	outer, err := base64.URLEncoding.DecodeString(sendGet(t, h, hintFor("rp1", idToken)))
	require.NoError(t, err)
	plain, err := base64.RawURLEncoding.DecodeString(string(outer))
	require.NoError(t, err)
	var form struct {
		Data struct {
			ClientId, PostLogoutRedirectUri, SubjectId, SessionId string
			ClientIds                                             []string
			Parameters                                            map[string][]string
		}
	}
	require.NoError(t, json.Unmarshal(plain, &form))
	require.Equal(t, "rp1", form.Data.ClientId)
	require.Equal(t, signedOutPage("rp1"), form.Data.PostLogoutRedirectUri, "the address is stored as requested")
	require.Equal(t, "bob", form.Data.SubjectId)
	require.Equal(t, sid, form.Data.SessionId)
	require.Equal(t, []string{"rp1"}, form.Data.ClientIds)
	require.Equal(t, map[string][]string{"state": {"s 1"}, "id_token_hint_sid": {sid}}, form.Data.Parameters)
}
