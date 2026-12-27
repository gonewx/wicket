// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	htmlpkg "html"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	urlpkg "net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const backChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// relyingParty is a back-channel logout receiver: it records every logout
// token posted to it and answers with the configured status. When block is
// set, it holds each request until the channel is closed.
type relyingParty struct {
	server *httptest.Server
	status int
	block  chan struct{}

	mu          sync.Mutex
	tokens      []string
	contentType []string
}

func newRelyingParty(t *testing.T, status int) *relyingParty {
	t.Helper()
	rp := &relyingParty{status: status}
	rp.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rp.block != nil {
			<-rp.block
		}
		if err := r.ParseForm(); err == nil {
			rp.mu.Lock()
			rp.tokens = append(rp.tokens, r.PostForm.Get("logout_token"))
			rp.contentType = append(rp.contentType, r.Header.Get("Content-Type"))
			rp.mu.Unlock()
		}
		w.WriteHeader(rp.status)
	}))
	t.Cleanup(rp.server.Close)
	return rp
}

// blocking makes the receiver hold requests; the hold is released before the
// server closes, since cleanups run in reverse registration order.
func (rp *relyingParty) blocking(t *testing.T) {
	t.Helper()
	rp.block = make(chan struct{})
	t.Cleanup(func() { close(rp.block) })
}

func (rp *relyingParty) received() []string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return append([]string(nil), rp.tokens...)
}

func (rp *relyingParty) uri() string {
	return rp.server.URL + "/backchannel-logout"
}

func relyingPartyClient(id string, rp *relyingParty) *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = id
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesImplicit); err != nil {
		panic(err)
	}
	client.RequireConsent = false
	client.AllowedScopes = []string{"openid"}
	client.RedirectUris = []string{"https://" + id + "/callback"}
	client.AllowAccessTokensViaBrowser = true
	if rp != nil {
		client.BackChannelLogoutUri = rp.uri()
	}
	return client
}

// newPipeline assembles the default composition root with the given clients
// and the host wiring an end-session flow needs. The host injects an HTTP
// client that reaches the local receivers. Server-side sessions stay off, as
// in the default assembly.
func newPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	return newPipelineWithBackChannelTimeout(t, 5*time.Second, clients...)
}

// newPipelineWithBackChannelTimeout is newPipeline with the given timeout on
// the injected back-channel logout client. Data protection is on: without it
// the logout page always asks the user.
func newPipelineWithBackChannelTimeout(t testing.TB, timeout time.Duration, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	protectMessages(pipeline)
	pipeline.Clients = clients
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: timeout}
	pipeline.Start(t)

	pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	return pipeline
}

// protectMessages turns data protection on with a fixed key; it is called
// before the pipeline is initialized.
func protectMessages(pipeline *integration_common.WicketPipeline) {
	pipeline.Root.ServerConfig().EnableDataProtection()
	pipeline.Root.ServerConfig().SetDataProtectionKey(bytes.Repeat([]byte{7}, 32))
}

// newUnprotectedSessionPipeline is newSessionPipeline without data
// protection, the default of a host that does not turn it on.
func newUnprotectedSessionPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Clients = clients
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	pipeline.Start(t)

	pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	return pipeline
}

// newSessionPipeline is newPipeline with server-side sessions enabled, the
// assembly in which back-channel logout is delivered. The test server speaks
// plain HTTP, so the session cookie must not be marked Secure.
func newSessionPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	return newSessionPipelineWithBackChannelTimeout(t, 5*time.Second, clients...)
}

// newSessionPipelineWithBackChannelTimeout is newSessionPipeline with the
// given timeout on the injected back-channel logout client.
func newSessionPipelineWithBackChannelTimeout(t testing.TB, timeout time.Duration, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := newPipelineWithBackChannelTimeout(t, timeout, clients...)
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	return pipeline
}

func sessionCookieName(pipeline *integration_common.WicketPipeline) string {
	if name := pipeline.Options.ServerSideSessions.CookieName; name != "" {
		return name
	}
	return "wicket.session"
}

func issueIdentityToken(t *testing.T, pipeline *integration_common.WicketPipeline, clientId string) string {
	t.Helper()
	authorization := pipeline.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId:     clientId,
		ResponseType: "id_token",
		Scope:        "openid",
		RedirectUri:  "https://" + clientId + "/callback",
		State:        "state",
		Nonce:        "nonce",
	})
	require.NotNil(t, authorization)
	idToken := authorization.IdentityToken()
	require.NotEmpty(t, idToken)
	return idToken
}

// signOut sends the end-session request (with the identity token as hint when
// given), lets the host logout page read the logout context and sign the user
// out, and returns the callback iframe address that page would render, which
// is empty when the provider offers none.
func signOut(t *testing.T, pipeline *integration_common.WicketPipeline, idToken string) string {
	t.Helper()
	endSession, err := urlpkg.JoinPath(pipeline.TestServer.URL, integration_common.EndSessionEndpoint)
	require.NoError(t, err)
	if idToken != "" {
		endSession += "?id_token_hint=" + urlpkg.QueryEscape(idToken)
	}
	pipeline.LogoutWasCalled = false
	pipeline.LogoutRequest = nil
	response, err := pipeline.BrowserClient.Get(endSession)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.True(t, pipeline.LogoutWasCalled)
	require.NotNil(t, pipeline.LogoutRequest)
	return pipeline.LogoutRequest.SignOutIFrameUrl
}

// seedSession records a server-side session in the container's session store,
// standing in for the session a sign-in to those clients would have created.
func seedSession(t *testing.T, pipeline *integration_common.WicketPipeline, sessionId string, subjectId string, clientIds ...string) {
	t.Helper()
	at := now(pipeline)
	require.NoError(t, godi.GetRequired[sessionpkg.Store](pipeline.Root).CreateSession(context.Background(), &sessionpkg.Record{
		SessionID: sessionId,
		SubjectID: subjectId,
		Created:   at,
		Renewed:   at,
		Expires:   at.Add(time.Hour),
		ClientIDs: clientIds,
	}))
}

// publishLogoutContext publishes a logout context naming no subject through
// the container's logout context store, as the host logout page does when it
// reads the logout context, and returns the callback iframe address carrying
// its handle.
func publishLogoutContext(t *testing.T, pipeline *integration_common.WicketPipeline, created time.Time, sessionId string, clientIds ...string) string {
	t.Helper()
	store := pipeline.Root.NewMessageStore_contexts_LogoutNotificationContext()
	handle, err := store.Write(context.Background(), messages.NewMessageWithCreated(&contexts.LogoutNotificationContext{
		SessionId: sessionId,
		ClientIds: clientIds,
	}, created.Unix()))
	require.NoError(t, err)
	return pipeline.TestServer.URL + integration_common.EndSessionCallbackEndpoint + "?endSessionId=" + urlpkg.QueryEscape(handle)
}

func now(pipeline *integration_common.WicketPipeline) time.Time {
	return godi.GetRequired[services.SystemClock](pipeline.Root).Now()
}

// loadCallback loads the callback iframe and asserts it renders the HTML page.
func loadCallback(t *testing.T, pipeline *integration_common.WicketPipeline, frameUrl string) {
	t.Helper()
	response, err := pipeline.BrowserClient.Get(frameUrl)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	require.Equal(t, "text/html", mediaType)
	// The page arrives before the relying parties are notified; the end of the
	// response tells that they were.
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
}

func getJson(t *testing.T, client *http.Client, address string) map[string]any {
	t.Helper()
	response, err := client.Get(address)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	document := map[string]any{}
	require.NoError(t, json.Unmarshal(body, &document))
	return document
}

func discovery(t *testing.T, pipeline *integration_common.WicketPipeline) map[string]any {
	t.Helper()
	return getJson(t, pipeline.TestServer.Client(), pipeline.TestServer.URL+integration_common.DiscoveryEndpoint)
}

// verifiedClaims checks the token signature against the JWKS published through
// discovery and returns its typ header and claims.
func verifiedClaims(t *testing.T, pipeline *integration_common.WicketPipeline, token string) (string, map[string]any) {
	t.Helper()
	jwksUri, ok := discovery(t, pipeline)["jwks_uri"].(string)
	require.True(t, ok)
	response, err := pipeline.TestServer.Client().Get(jwksUri)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	set, err := jwk.Parse(body)
	require.NoError(t, err)

	_, err = jwt.Parse([]byte(token), jwt.WithKeySet(set), jwt.WithValidate(false))
	require.NoError(t, err, "logout token must verify against the published JWKS")

	return unverifiedClaims(t, token)
}

func unverifiedClaims(t *testing.T, token string) (string, map[string]any) {
	t.Helper()
	msg, err := jws.Parse([]byte(token))
	require.NoError(t, err)
	typ, _ := msg.Signatures()[0].ProtectedHeaders().Type()
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(msg.Payload(), &claims))
	return typ, claims
}

func TestDiscoveryAdvertisesBackChannelLogoutOnlyWithSessions(t *testing.T) {
	for name, tc := range map[string]struct {
		pipeline func(testing.TB) *integration_common.WicketPipeline
		want     bool
	}{
		"default assembly": {pipeline: func(t testing.TB) *integration_common.WicketPipeline { return newPipeline(t) }},
		"server-side sessions": {
			pipeline: func(t testing.TB) *integration_common.WicketPipeline { return newSessionPipeline(t) },
			want:     true,
		},
		"server-side sessions without check-session": {
			pipeline: func(t testing.TB) *integration_common.WicketPipeline {
				pipeline := newSessionPipeline(t)
				pipeline.Options.Endpoints.EnableCheckSessionEndpoint = false
				return pipeline
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			document := discovery(t, tc.pipeline(t))

			if tc.want {
				require.Equal(t, true, document[wicket.DiscoveryBackchannelLogoutSupported])
				require.Equal(t, true, document["backchannel_logout_session_supported"])
				return
			}
			require.NotContains(t, document, wicket.DiscoveryBackchannelLogoutSupported)
			require.NotContains(t, document, "backchannel_logout_session_supported")
		})
	}
}

func TestFullSignOutDeliversAVerifiableLogoutToken(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	sid, ok := idClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)

	require.NotNil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, sessionCookieName(pipeline)),
		"the browser holds the session cookie while signed in")
	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	require.Nil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, sessionCookieName(pipeline)),
		"signing out of the default scheme ends the session cookie")
	loadCallback(t, pipeline, frameUrl)

	tokens := rp.received()
	require.Len(t, tokens, 1)
	require.Equal(t, "application/x-www-form-urlencoded", rp.contentType[0])
	typ, claims := verifiedClaims(t, pipeline, tokens[0])

	require.Equal(t, "logout+jwt", typ)
	require.Equal(t, discovery(t, pipeline)["issuer"], claims["iss"])
	require.Contains(t, []any{"rp1", []any{"rp1"}}, claims["aud"])
	iat, ok := claims["iat"].(float64)
	require.True(t, ok)
	exp, ok := claims["exp"].(float64)
	require.True(t, ok)
	require.Greater(t, exp, iat)
	require.LessOrEqual(t, exp-iat, float64(120))
	jti, ok := claims["jti"].(string)
	require.True(t, ok)
	require.NotEmpty(t, jti)
	events, ok := claims["events"].(map[string]any)
	require.True(t, ok, "events must be a JSON object")
	event, ok := events[backChannelLogoutEvent].(map[string]any)
	require.True(t, ok, "the logout event must be a JSON object")
	require.Empty(t, event)
	require.NotContains(t, claims, "nonce")
	require.Equal(t, sid, claims["sid"])
	require.Equal(t, "bob", claims["sub"])
}

func TestFullSignOutInTheDefaultAssemblyDeliversNothing(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newPipeline(t, relyingPartyClient("rp1", rp))

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	require.NotContains(t, idClaims, "sid")

	require.Empty(t, signOut(t, pipeline, idToken))
	require.Empty(t, rp.received())
	require.NotContains(t, discovery(t, pipeline), wicket.DiscoveryBackchannelLogoutSupported)
}

func TestFullSignOutWithoutCheckSessionDeliversNothing(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))
	pipeline.Options.Endpoints.EnableCheckSessionEndpoint = false

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")

	if frameUrl := signOut(t, pipeline, idToken); frameUrl != "" {
		loadCallback(t, pipeline, frameUrl)
	}
	require.Empty(t, rp.received())
}

func TestAnonymousSignOutAfterLogoutDeliversNoMore(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)
	require.Len(t, rp.received(), 1)

	require.Empty(t, signOut(t, pipeline, ""))
	require.Len(t, rp.received(), 1)
}

func TestAnotherUsersSessionIsNotAdopted(t *testing.T) {
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", nil))
	cookieName := sessionCookieName(pipeline)

	require.NoError(t, pipeline.Login("bob"))
	bobsSession := pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, cookieName)
	require.NotNil(t, bobsSession)

	require.NoError(t, pipeline.Login("alice"))
	server, err := urlpkg.Parse(pipeline.TestServer.URL)
	require.NoError(t, err)
	pipeline.BrowserClient.Jar.SetCookies(server, []*http.Cookie{{Name: cookieName, Value: bobsSession.Value, Path: "/"}})

	_, claims := unverifiedClaims(t, issueIdentityToken(t, pipeline, "rp1"))
	require.Equal(t, "alice", claims["sub"])
	require.NotContains(t, claims, "sid")
}

func TestSigningOutOfAnotherSchemeKeepsTheSession(t *testing.T) {
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", nil))
	cookieName := sessionCookieName(pipeline)

	// A host page signing out of a temporary external scheme, served from the
	// same container.
	host := httptest.NewServer(hosting.ScopeMiddleware(pipeline.Root)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := hosting.ScopeFrom(r.Context())
		contextAccessor := godi.GetRequired[accessor.HttpContextAccessor](scope)
		contextAccessor.SetRequest(r)
		if responseAccessor, ok := contextAccessor.(accessor.HttpResponseWriterAccessor); ok {
			responseAccessor.SetResponseWriter(w)
		}
		_ = godi.GetRequired[auth.Service](scope).SignOut(r, w, "external", nil)
		w.WriteHeader(http.StatusOK)
	})))
	t.Cleanup(host.Close)

	require.NoError(t, pipeline.Login("bob"))
	require.NotNil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, cookieName))

	response, err := pipeline.BrowserClient.Get(host.URL + "/signout-external")
	require.NoError(t, err)
	_ = response.Body.Close()

	require.NotNil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, cookieName))
	_, claims := unverifiedClaims(t, issueIdentityToken(t, pipeline, "rp1"))
	sid, ok := claims["sid"].(string)
	require.True(t, ok)
	require.NotEmpty(t, sid)
}

func TestForgedLogoutContextDeliversNothing(t *testing.T) {
	for name, newAssembly := range map[string]func(testing.TB, ...*storage_models.Client) *integration_common.WicketPipeline{
		"default assembly":     newPipeline,
		"server-side sessions": newSessionPipeline,
	} {
		t.Run(name, func(t *testing.T) {
			rp := newRelyingParty(t, http.StatusOK)
			pipeline := newAssembly(t, relyingPartyClient("rp1", rp))

			loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "forged-session", "rp1"))

			require.Empty(t, rp.received())
		})
	}
}

func TestLogoutContextWithoutSessionDeliversNothing(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "", "rp1"))

	require.Empty(t, rp.received())
}

func TestOnlyClientsRecordedForTheSessionAreNotified(t *testing.T) {
	recorded := newRelyingParty(t, http.StatusOK)
	unrecorded := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("recorded", recorded), relyingPartyClient("unrecorded", unrecorded))
	seedSession(t, pipeline, "session-1", "bob", "recorded")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "recorded", "unrecorded"))

	require.Len(t, recorded.received(), 1)
	require.Empty(t, unrecorded.received())
}

func TestFailingRelyingPartyDoesNotBlockOthers(t *testing.T) {
	failing := newRelyingParty(t, http.StatusInternalServerError)
	healthy := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("failing", failing), relyingPartyClient("healthy", healthy))
	seedSession(t, pipeline, "session-1", "bob", "failing", "healthy")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "failing", "healthy"))

	require.Len(t, healthy.received(), 1)
	require.Len(t, failing.received(), 1)
}

func TestUnresponsiveRelyingPartyIsBoundedByTheHostClientTimeout(t *testing.T) {
	stuck := newRelyingParty(t, http.StatusOK)
	stuck.blocking(t)
	healthy := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipelineWithBackChannelTimeout(t, 300*time.Millisecond, relyingPartyClient("stuck", stuck), relyingPartyClient("healthy", healthy))
	seedSession(t, pipeline, "session-1", "bob", "stuck", "healthy")
	frameUrl := publishLogoutContext(t, pipeline, now(pipeline), "session-1", "stuck", "healthy")

	started := time.Now()
	loadCallback(t, pipeline, frameUrl)
	require.Less(t, time.Since(started), 3*time.Second)

	require.Len(t, healthy.received(), 1)
	require.Empty(t, stuck.received())
}

func TestSessionRequiredClientReceivesSid(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	client := relyingPartyClient("rp1", rp)
	client.BackChannelLogoutSessionRequired = true
	pipeline := newSessionPipeline(t, client)
	seedSession(t, pipeline, "session-1", "bob", "rp1")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "rp1"))

	tokens := rp.received()
	require.Len(t, tokens, 1)
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Equal(t, "session-1", claims["sid"])
}

func TestClientWithoutBackChannelLogoutUriIsNotNotified(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("registered", rp), relyingPartyClient("unregistered", nil))
	seedSession(t, pipeline, "session-1", "bob", "unregistered", "registered")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "unregistered", "registered"))

	tokens := rp.received()
	require.Len(t, tokens, 1)
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Contains(t, []any{"registered", []any{"registered"}}, claims["aud"])
}

func TestDisabledClientIsNotNotified(t *testing.T) {
	disabled := newRelyingParty(t, http.StatusOK)
	enabled := newRelyingParty(t, http.StatusOK)
	client := relyingPartyClient("disabled", disabled)
	client.Enabled = false
	pipeline := newSessionPipeline(t, client, relyingPartyClient("enabled", enabled))
	seedSession(t, pipeline, "session-1", "bob", "disabled", "enabled")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "disabled", "enabled"))

	require.Empty(t, disabled.received())
	require.Len(t, enabled.received(), 1)
}

func TestStaleLogoutContextRendersWithoutDelivery(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))
	seedSession(t, pipeline, "session-1", "bob", "rp1")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline).Add(-301*time.Second), "session-1", "rp1"))

	require.Empty(t, rp.received())
}

func TestInvalidCallbackDeliversNothing(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))
	seedSession(t, pipeline, "session-1", "bob", "rp1")
	frameUrl := publishLogoutContext(t, pipeline, now(pipeline), "session-1", "rp1")

	withoutHandle := frameUrl[:strings.Index(frameUrl, "?")]
	response, err := pipeline.BrowserClient.Get(withoutHandle)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusBadRequest, response.StatusCode)
	require.Empty(t, rp.received())
}

// newRevokingSessionPipeline is newSessionPipeline with the grants of a
// browser session revoked once another subject signs in on it, the assembly
// in which signing the same subject in again continues the session and the
// session cookie carries the protected session id.
func newRevokingSessionPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Root.ServerConfig().SetRevokeGrantsOnSessionSubjectChange(true)
	pipeline.Root.ServerConfig().SetSessionCookieDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	pipeline.Clients = clients
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	pipeline.Start(t)

	pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	return pipeline
}

func TestSigningInAgainKeepsTheClientsOfTheSessionNotified(t *testing.T) {
	first := newRelyingParty(t, http.StatusOK)
	second := newRelyingParty(t, http.StatusOK)
	pipeline := newRevokingSessionPipeline(t, relyingPartyClient("rp1", first), relyingPartyClient("rp2", second))

	require.NoError(t, pipeline.Login("bob"))
	_, firstClaims := unverifiedClaims(t, issueIdentityToken(t, pipeline, "rp1"))
	sid, ok := firstClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp2")
	_, secondClaims := unverifiedClaims(t, idToken)
	require.Equal(t, sid, secondClaims["sid"], "signing in again continues the session")

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)

	for name, rp := range map[string]*relyingParty{"rp1": first, "rp2": second} {
		tokens := rp.received()
		require.Len(t, tokens, 1, "%s receives a logout token", name)
		_, claims := verifiedClaims(t, pipeline, tokens[0])
		require.Equal(t, sid, claims["sid"], "%s is told the session of the first sign-in", name)
	}
}

func TestSigningInAgainKeepsTheFrontChannelClientsOfTheSessionNotified(t *testing.T) {
	clients := make([]*storage_models.Client, 0, 2)
	for _, id := range []string{"rp1", "rp2"} {
		client := relyingPartyClient(id, nil)
		client.FrontChannelLogoutUri = "https://" + id + "/signout"
		clients = append(clients, client)
	}
	pipeline := newRevokingSessionPipeline(t, clients...)

	require.NoError(t, pipeline.Login("bob"))
	_, firstClaims := unverifiedClaims(t, issueIdentityToken(t, pipeline, "rp1"))
	sid, ok := firstClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp2")

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	response, err := pipeline.BrowserClient.Get(frameUrl)
	require.NoError(t, err)
	html, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	query := "iss=" + urlpkg.QueryEscape(pipeline.TestServer.URL) + "&sid=" + urlpkg.QueryEscape(sid)
	for _, id := range []string{"rp1", "rp2"} {
		require.Contains(t, string(html), htmlpkg.EscapeString("https://"+id+"/signout?"+query),
			"%s is told the session of the first sign-in", id)
	}
}

const deviceClientSecret = "secret"

// deviceRelyingPartyClient is a confidential client allowed only the device
// flow; it never reaches the authorization endpoint.
func deviceRelyingPartyClient(id string, rp *relyingParty) *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = id
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256(deviceClientSecret)
	client.ClientSecrets = []*storage_models.Secret{secret}
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesDeviceFlow); err != nil {
		panic(err)
	}
	client.AllowedScopes = []string{"openid"}
	client.BackChannelLogoutUri = rp.uri()
	return client
}

func postForm(t *testing.T, pipeline *integration_common.WicketPipeline, path string, form urlpkg.Values) (int, string) {
	t.Helper()
	response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+path, form)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode, string(body)
}

// signInDevice runs the device flow for clientId: it asks for codes, approves
// the user code for subject within sessionId as the host's verification page
// does, and returns the identity token the device redeems.
func signInDevice(t *testing.T, pipeline *integration_common.WicketPipeline, clientId, subject, sessionId string) string {
	t.Helper()
	status, body := postForm(t, pipeline, integration_common.DeviceAuthorization, urlpkg.Values{
		"client_id":     {clientId},
		"client_secret": {deviceClientSecret},
		"scope":         {"openid"},
	})
	require.Equal(t, http.StatusOK, status, "device authorization: %s", body)
	deviceCode := gjson.Get(body, "device_code").String()
	userCode := gjson.Get(body, "user_code").String()
	require.NotEmpty(t, deviceCode)
	require.NotEmpty(t, userCode)

	principal, err := models.NewLocalUser(models.WithLocalUserSubjectId(subject)).CreatePrincipal()
	require.NoError(t, err)
	scope := pipeline.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	interaction := godi.GetRequired[services.DeviceFlowInteractionService](scope)
	require.NoError(t, interaction.Approve(context.Background(), userCode, principal, sessionId, []string{"openid"}))

	status, body = postForm(t, pipeline, integration_common.TokenEndpoint, urlpkg.Values{
		"grant_type":    {wicket.GrantTypeDeviceCode},
		"client_id":     {clientId},
		"client_secret": {deviceClientSecret},
		"device_code":   {deviceCode},
	})
	require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
	idToken := gjson.Get(body, "id_token").String()
	require.NotEmpty(t, idToken, "token endpoint: %s", body)
	return idToken
}

// A device approved within a browser session is one of that session's
// clients: signing out of the browser session notifies it over the back
// channel with the sid its identity token carries.
func TestDeviceApprovedWithinTheSessionIsNotifiedOnSignOut(t *testing.T) {
	browser := newRelyingParty(t, http.StatusOK)
	device := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", browser), deviceRelyingPartyClient("device", device))

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	sid, ok := idClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)

	_, deviceClaims := unverifiedClaims(t, signInDevice(t, pipeline, "device", "bob", sid))
	require.Equal(t, sid, deviceClaims["sid"], "the device identity token carries the approving session")

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)

	require.Len(t, browser.received(), 1)
	tokens := device.received()
	require.Len(t, tokens, 1, "the device client receives a logout token")
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Contains(t, []any{"device", []any{"device"}}, claims["aud"])
	require.Equal(t, sid, claims["sid"])
	require.Equal(t, "bob", claims["sub"])
}

// A device approved with a session id the provider does not know carries no
// sid and is not one of the browser session's clients.
func TestDeviceApprovedWithAnUnknownSessionIsNotNotified(t *testing.T) {
	browser := newRelyingParty(t, http.StatusOK)
	device := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", browser), deviceRelyingPartyClient("device", device))

	require.NoError(t, pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "rp1")

	_, deviceClaims := unverifiedClaims(t, signInDevice(t, pipeline, "device", "bob", "unknown-session"))
	require.NotContains(t, deviceClaims, "sid", "an unknown session id is dropped")

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)

	require.Len(t, browser.received(), 1)
	require.Empty(t, device.received())
}

// newDataProtectedSessionPipeline is newSessionPipeline with data protection
// enabled before the pipeline freezes, so message handles are sealed with
// the AEAD provider (random key).
func newDataProtectedSessionPipeline(t testing.TB, clients ...*storage_models.Client) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Root.ServerConfig().EnableDataProtection()
	pipeline.Clients = clients
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
	pipeline.Start(t)

	pipeline.Options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false
	return pipeline
}

// forgedLogoutHandle builds a logout context handle by hand, as an attacker
// who knows a session id would: the message JSON encoded the way the default
// provider and the message store encode it, with no key involved.
func forgedLogoutHandle(t *testing.T, created time.Time, sessionId string, clientIds ...string) string {
	t.Helper()
	plain, err := json.Marshal(messages.NewMessageWithCreated(&contexts.LogoutNotificationContext{
		SessionId: sessionId,
		ClientIds: clientIds,
	}, created.Unix()))
	require.NoError(t, err)
	encoded := base64.RawURLEncoding.EncodeToString(plain)
	return base64.URLEncoding.EncodeToString([]byte(encoded))
}

func callbackUrl(pipeline *integration_common.WicketPipeline, handle string) string {
	return pipeline.TestServer.URL + integration_common.EndSessionCallbackEndpoint + "?endSessionId=" + urlpkg.QueryEscape(handle)
}

func TestHandForgedLogoutHandle(t *testing.T) {
	t.Run("data protection off delivers the forged logout", func(t *testing.T) {
		rp := newRelyingParty(t, http.StatusOK)
		pipeline := newUnprotectedSessionPipeline(t, relyingPartyClient("rp1", rp))
		require.False(t, pipeline.Root.ServerConfig().DataProtectionEnabled())
		seedSession(t, pipeline, "session-1", "bob", "rp1")

		loadCallback(t, pipeline, callbackUrl(pipeline, forgedLogoutHandle(t, now(pipeline), "session-1", "rp1")))

		require.Eventually(t, func() bool { return len(rp.received()) == 1 }, 5*time.Second, 10*time.Millisecond,
			"without data protection the hand-forged handle is accepted")
	})

	t.Run("data protection on refuses the forged handle and delivers the genuine one", func(t *testing.T) {
		rp := newRelyingParty(t, http.StatusOK)
		pipeline := newDataProtectedSessionPipeline(t, relyingPartyClient("rp1", rp))
		require.True(t, pipeline.Root.ServerConfig().DataProtectionEnabled())
		seedSession(t, pipeline, "session-1", "bob", "rp1")

		response, err := pipeline.BrowserClient.Get(callbackUrl(pipeline, forgedLogoutHandle(t, now(pipeline), "session-1", "rp1")))
		require.NoError(t, err)
		_ = response.Body.Close()
		require.Equal(t, http.StatusBadRequest, response.StatusCode)

		// The genuine handle, written by the container's message store, is
		// delivered; the forged one before it left nothing behind.
		loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "rp1"))
		require.Eventually(t, func() bool { return len(rp.received()) >= 1 }, 5*time.Second, 10*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		require.Len(t, rp.received(), 1, "only the genuine handle triggers a back-channel logout")
	})
}

// signInDeliversLogout signs bob in to rp1, signs him out and asserts the
// identity token carried sid and rp1 received a logout token with the same
// sid and bob's subject; it returns that sid.
func signInDeliversLogout(t *testing.T, pipeline *integration_common.WicketPipeline, rp *relyingParty) string {
	t.Helper()
	require.NoError(t, pipeline.Login("bob"))
	require.NotNil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, sessionCookieName(pipeline)),
		"signing in establishes the session cookie")
	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	sid, ok := idClaims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)

	tokens := rp.received()
	require.Len(t, tokens, 1)
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Equal(t, sid, claims["sid"])
	require.Equal(t, "bob", claims["sub"])
	return sid
}

// TestHostSigningInOnlyEstablishesTheSession covers a host whose sign-in only
// calls auth.Service.SignIn: the authentication service establishes the
// server-side session, so the identity token carries sid and signing out
// notifies the relying party.
func TestHostSigningInOnlyEstablishesTheSession(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))
	require.False(t, pipeline.HostCreatesSessionInSignIn)

	sid := signInDeliversLogout(t, pipeline, rp)

	records, err := godi.GetRequired[sessionpkg.Store](pipeline.Root).GetSessionsBySubjectID(context.Background(), "bob")
	require.NoError(t, err)
	require.Len(t, records, 1, "one sign-in records one session")
	require.Equal(t, sid, records[0].SessionID)
}

// TestHostCreatingTheSessionItselfKeepsASingleSession covers a host whose
// sign-in handler also calls CreateSessionId: the sign-in still records a
// single session for the subject and signing out notifies the relying party.
func TestHostCreatingTheSessionItselfKeepsASingleSession(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("rp1", rp))
	pipeline.HostCreatesSessionInSignIn = true

	require.NoError(t, pipeline.Login("bob"))
	records, err := godi.GetRequired[sessionpkg.Store](pipeline.Root).GetSessionsBySubjectID(context.Background(), "bob")
	require.NoError(t, err)
	require.Len(t, records, 1, "one sign-in records one session")

	idToken := issueIdentityToken(t, pipeline, "rp1")
	_, idClaims := unverifiedClaims(t, idToken)
	require.Equal(t, records[0].SessionID, idClaims["sid"])

	frameUrl := signOut(t, pipeline, idToken)
	require.NotEmpty(t, frameUrl)
	loadCallback(t, pipeline, frameUrl)
	tokens := rp.received()
	require.Len(t, tokens, 1)
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Equal(t, records[0].SessionID, claims["sid"])
	require.Equal(t, "bob", claims["sub"])
}

// TestHostSigningInOnlyWithoutSessionsEstablishesNoSession covers the same
// host with server-side sessions off: no session is established, so the
// identity token carries no sid.
func TestHostSigningInOnlyWithoutSessionsEstablishesNoSession(t *testing.T) {
	pipeline := newPipeline(t, relyingPartyClient("rp1", nil))

	require.NoError(t, pipeline.Login("bob"))
	_, idClaims := unverifiedClaims(t, issueIdentityToken(t, pipeline, "rp1"))
	require.NotContains(t, idClaims, "sid")
	require.Nil(t, pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, sessionCookieName(pipeline)))
}
