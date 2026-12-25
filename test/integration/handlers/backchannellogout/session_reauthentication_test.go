// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"context"
	"errors"
	htmlpkg "html"
	"io"
	"net/http"
	"net/http/httptest"
	urlpkg "net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// sessionAssemblies are the assemblies with server-side sessions, with and
// without the grants of a browser session revoked once another subject signs
// in on it.
var sessionAssemblies = map[string]func(...*storage_models.Client) *integration_common.WicketPipeline{
	"revocation is off": newSessionPipeline,
	"revocation is on":  newRevokingSessionPipeline,
}

// signedInAt is when a user of these tests authenticated first.
var signedInAt = time.Now().Add(-10 * time.Minute).Truncate(time.Second)

// user describes a sign-in of subject at the given time through the given
// authentication method and identity provider.
func user(subject string, at time.Time, method, provider string) *models.LocalUser {
	return &models.LocalUser{
		SubjectId:             subject,
		AuthenticationTime:    &at,
		AuthenticationMethods: []string{method},
		IdentityProvider:      provider,
	}
}

func signIn(t *testing.T, pipeline *integration_common.WicketPipeline, user *models.LocalUser) {
	t.Helper()
	principal, err := user.CreatePrincipal()
	require.NoError(t, err)
	require.NoError(t, pipeline.LoginWithPrincipal(principal))
}

// reauthenticate sends clientId's authorization request with prompt=login, has
// user sign in on the login page and returns the identity token the client
// then receives.
func reauthenticate(t *testing.T, pipeline *integration_common.WicketPipeline, clientId, scope string, user *models.LocalUser) string {
	t.Helper()
	principal, err := user.CreatePrincipal()
	require.NoError(t, err)
	pipeline.Subject = principal
	pipeline.LoginWasCalled = false
	pipeline.BrowserClient.AllowAutoRedirect = false
	defer func() { pipeline.BrowserClient.AllowAutoRedirect = true }()

	address, err := pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
		ClientId:     clientId,
		ResponseType: "id_token",
		Scope:        scope,
		RedirectUri:  "https://" + clientId + "/callback",
		State:        "state",
		Nonce:        "nonce",
		Extra:        urlpkg.Values{wicket.AuthorizeRequestPrompt: {"login"}},
	})
	require.NoError(t, err)
	for range 5 {
		response, err := pipeline.BrowserClient.Get(address.String())
		require.NoError(t, err)
		_ = response.Body.Close()
		require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, response.StatusCode)
		address, err = response.Location()
		require.NoError(t, err)
		if address.Host == clientId {
			require.True(t, pipeline.LoginWasCalled, "prompt=login shows the login page")
			fragment, err := urlpkg.ParseQuery(address.Fragment)
			require.NoError(t, err)
			require.NotEmpty(t, fragment.Get("id_token"), address.String())
			return fragment.Get("id_token")
		}
	}
	t.Fatal("the authorization request does not return to the client")
	return ""
}

func identityClaims(t *testing.T, token string) (map[string]any, string) {
	t.Helper()
	_, claims := unverifiedClaims(t, token)
	sid, ok := claims["sid"].(string)
	require.True(t, ok, "identity token issued within a session carries sid")
	require.NotEmpty(t, sid)
	return claims, sid
}

// notifiedClient is a client of rp with both logout channels.
func notifiedClient(id string, rp *relyingParty) *storage_models.Client {
	client := relyingPartyClient(id, rp)
	client.FrontChannelLogoutUri = "https://" + id + "/signout"
	return client
}

// requireNotified loads the callback iframe and asserts that every relying
// party is told, once per channel, that the session sid ended.
func requireNotified(t *testing.T, pipeline *integration_common.WicketPipeline, frameUrl, sid string, parties map[string]*relyingParty) {
	t.Helper()
	require.NotEmpty(t, frameUrl)
	response, err := pipeline.BrowserClient.Get(frameUrl)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	query := "iss=" + urlpkg.QueryEscape(pipeline.TestServer.URL) + "&sid=" + urlpkg.QueryEscape(sid)
	for id, rp := range parties {
		require.Equal(t, 1, strings.Count(string(body), htmlpkg.EscapeString("https://"+id+"/signout?"+query)),
			"%s is notified through the front channel", id)
		requireLogoutToken(t, pipeline, rp, id, sid)
	}
}

func requireLogoutToken(t *testing.T, pipeline *integration_common.WicketPipeline, rp *relyingParty, id, sid string) {
	t.Helper()
	tokens := rp.received()
	require.Len(t, tokens, 1, "%s receives a logout token", id)
	_, claims := verifiedClaims(t, pipeline, tokens[0])
	require.Equal(t, sid, claims["sid"], "%s is told the session it knows", id)
}

func sessionsOf(t *testing.T, pipeline *integration_common.WicketPipeline, subject string) []*sessionpkg.Record {
	t.Helper()
	records, err := godi.GetRequired[sessionpkg.Store](pipeline.Root).GetSessionsBySubjectID(context.Background(), subject)
	require.NoError(t, err)
	return records
}

func sessionCookie(t *testing.T, pipeline *integration_common.WicketPipeline) *http.Cookie {
	t.Helper()
	cookie := pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, sessionCookieName(pipeline))
	require.NotNil(t, cookie, "the browser holds the session cookie")
	return cookie
}

// plantSessionCookie sets the session cookie of the browser to value.
func plantSessionCookie(t *testing.T, pipeline *integration_common.WicketPipeline, value string) {
	t.Helper()
	server, err := urlpkg.Parse(pipeline.TestServer.URL)
	require.NoError(t, err)
	pipeline.BrowserClient.Jar.SetCookies(server, []*http.Cookie{{Name: sessionCookieName(pipeline), Value: value, Path: "/"}})
}

// useNewBrowser makes the pipeline drive another browser with no cookies.
func useNewBrowser(pipeline *integration_common.WicketPipeline) {
	client := *pipeline.TestServer.Client()
	pipeline.BrowserClient = integration_common.NewBrowserClient(&client)
}

func TestReauthenticationKeepsEarlierRelyingPartiesNotified(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name, func(t *testing.T) {
			first, second := newRelyingParty(t, http.StatusOK), newRelyingParty(t, http.StatusOK)
			pipeline := newAssembly(notifiedClient("rp1", first), notifiedClient("rp2", second))
			t.Cleanup(pipeline.TestServer.Close)

			signIn(t, pipeline, user("bob", signedInAt, "pwd", "local"))
			_, sid := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			idToken := reauthenticate(t, pipeline, "rp2", "openid", user("bob", signedInAt.Add(5*time.Minute), "otp", "local"))
			_, again := identityClaims(t, idToken)
			require.Equal(t, sid, again, "signing in again continues the session")
			require.Len(t, sessionsOf(t, pipeline, "bob"), 1)

			requireNotified(t, pipeline, signOut(t, pipeline, idToken), sid,
				map[string]*relyingParty{"rp1": first, "rp2": second})
		})
	}
}

func TestReauthenticationUpdatesAuthenticationClaims(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name, func(t *testing.T) {
			pipeline := newAssembly(relyingPartyClient("rp1", nil))
			t.Cleanup(pipeline.TestServer.Close)

			signIn(t, pipeline, user("bob", signedInAt, "pwd", "local"))
			before, sid := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			require.Equal(t, float64(signedInAt.Unix()), before["auth_time"])
			require.Equal(t, []any{"pwd"}, before["amr"])

			at := signedInAt.Add(5 * time.Minute)
			after, again := identityClaims(t, reauthenticate(t, pipeline, "rp1", "openid", user("bob", at, "otp", "local")))
			require.Equal(t, sid, again)
			require.Equal(t, float64(at.Unix()), after["auth_time"])
			require.Equal(t, []any{"otp"}, after["amr"])
		})
	}
}

// subjectProfile issues the requested claims the authenticated subject
// carries.
type subjectProfile struct{ services.ProfileService }

func (subjectProfile) GetProfileData(ctx *contexts.ProfileDataRequestContext) {
	ctx.AddRequestedClaims(ctx.Subject.Claims())
}

func TestReauthenticationWithAnotherIdentityProviderKeepsTheSession(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name, func(t *testing.T) {
			first, second := newRelyingParty(t, http.StatusOK), newRelyingParty(t, http.StatusOK)
			clients := []*storage_models.Client{notifiedClient("rp1", first), notifiedClient("rp2", second)}
			for _, client := range clients {
				client.AllowedScopes = []string{"openid", "provider"}
			}
			pipeline := newAssembly(clients...)
			t.Cleanup(pipeline.TestServer.Close)
			provider := storage_models.NewIdentityResource()
			provider.Name = "provider"
			provider.UserClaims = []string{wicket.JwtClaimTypesIdentityProvider}
			pipeline.IdentityScopes = append(pipeline.IdentityScopes, provider)
			pipeline.Profile = subjectProfile{ProfileService: pipeline.Profile}

			signIn(t, pipeline, user("bob", signedInAt, "pwd", "first"))
			before, sid := identityClaims(t, reauthenticate(t, pipeline, "rp1", "openid provider", user("bob", signedInAt, "pwd", "first")))
			require.Equal(t, "first", before["idp"])

			idToken := reauthenticate(t, pipeline, "rp2", "openid provider", user("bob", signedInAt.Add(5*time.Minute), "external", "second"))
			after, again := identityClaims(t, idToken)
			require.Equal(t, sid, again, "the session does not depend on the identity provider")
			require.Equal(t, "second", after["idp"])

			requireNotified(t, pipeline, signOut(t, pipeline, idToken), sid,
				map[string]*relyingParty{"rp1": first, "rp2": second})
		})
	}
}

// Signing out clears the session cookie but keeps the record, so a sign-in of
// the same subject whose request still carries the former cookie continues the
// session that ended.
func TestSignInAfterSignOutWithTheFormerCookieContinuesTheSession(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name+"/before the callback", func(t *testing.T) {
			second := newRelyingParty(t, http.StatusOK)
			pipeline := newAssembly(relyingPartyClient("rp1", nil), relyingPartyClient("rp2", second))
			t.Cleanup(pipeline.TestServer.Close)
			require.NoError(t, pipeline.Login("bob"))
			_, sid := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			idToken := issueIdentityToken(t, pipeline, "rp2")
			cookie := sessionCookie(t, pipeline)
			frameUrl := signOut(t, pipeline, idToken)
			require.NotEmpty(t, frameUrl)

			plantSessionCookie(t, pipeline, cookie.Value)
			require.NoError(t, pipeline.Login("bob"))
			_, again := identityClaims(t, issueIdentityToken(t, pipeline, "rp2"))
			require.Equal(t, sid, again)

			loadCallback(t, pipeline, frameUrl)
			requireLogoutToken(t, pipeline, second, "rp2", again)
		})
		t.Run(name+"/after the callback", func(t *testing.T) {
			rp := newRelyingParty(t, http.StatusOK)
			pipeline := newAssembly(relyingPartyClient("rp1", rp))
			t.Cleanup(pipeline.TestServer.Close)
			require.NoError(t, pipeline.Login("bob"))
			idToken := issueIdentityToken(t, pipeline, "rp1")
			_, sid := identityClaims(t, idToken)
			cookie := sessionCookie(t, pipeline)
			loadCallback(t, pipeline, signOut(t, pipeline, idToken))
			requireLogoutToken(t, pipeline, rp, "rp1", sid)

			plantSessionCookie(t, pipeline, cookie.Value)
			require.NoError(t, pipeline.Login("bob"))
			_, again := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			require.Equal(t, sid, again)
		})
	}
}

func TestSignInAfterSignOutStartsANewSession(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name, func(t *testing.T) {
			pipeline := newAssembly(relyingPartyClient("rp1", nil))
			t.Cleanup(pipeline.TestServer.Close)
			require.NoError(t, pipeline.Login("bob"))
			idToken := issueIdentityToken(t, pipeline, "rp1")
			_, sid := identityClaims(t, idToken)
			_ = signOut(t, pipeline, idToken)

			require.NoError(t, pipeline.Login("bob"))

			_, again := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			require.NotEqual(t, sid, again)
		})
	}
}

// While the revocation is off the session cookie carries the session id
// itself, which relying parties learn as sid.
func TestSignInContinuesAPlantedSessionOfTheSameSubject(t *testing.T) {
	for name, tc := range map[string]struct {
		subject   string
		continued bool
	}{
		"the same subject": {subject: "bob", continued: true},
		"another subject":  {subject: "alice"},
	} {
		t.Run(name, func(t *testing.T) {
			pipeline := newSessionPipeline(relyingPartyClient("rp1", nil))
			t.Cleanup(pipeline.TestServer.Close)
			require.NoError(t, pipeline.Login("bob"))
			_, sid := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))

			useNewBrowser(pipeline)
			plantSessionCookie(t, pipeline, sid)
			require.NoError(t, pipeline.Login(tc.subject))

			claims, planted := identityClaims(t, issueIdentityToken(t, pipeline, "rp1"))
			require.Equal(t, tc.subject, claims["sub"])
			if tc.continued {
				require.Equal(t, sid, planted)
			} else {
				require.NotEqual(t, sid, planted)
			}
		})
	}
}

// failingReadSessionStore fails the session reads while failing is set.
type failingReadSessionStore struct {
	sessionpkg.Store
	failing atomic.Bool
}

func (s *failingReadSessionStore) GetSession(ctx context.Context, sessionID string) (*sessionpkg.Record, error) {
	if s.failing.Load() {
		return nil, errors.New("session store unavailable")
	}
	return s.Store.GetSession(ctx, sessionID)
}

// newHostServer serves handler as the host does next to wicket. The browser
// sends it the same cookies as the pipeline's own server, since cookies do
// not tell ports apart.
func newHostServer(t *testing.T, pipeline *integration_common.WicketPipeline, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(hosting.ScopeMiddleware(pipeline.Root)(handler))
	t.Cleanup(server.Close)
	return server
}

// A host page that finds the session store failing first and records a client
// once the store is back still has that client notified at logout.
func TestHostPageReadFailureKeepsLogoutNotification(t *testing.T) {
	for name, revoke := range map[string]bool{"revocation is off": false, "revocation is on": true} {
		t.Run(name, func(t *testing.T) {
			first, second := newRelyingParty(t, http.StatusOK), newRelyingParty(t, http.StatusOK)
			store := &failingReadSessionStore{Store: sessionpkg.NewMemoryStore(nil)}
			pipeline := integration_common.NewWicketPipeline()
			cfg := pipeline.Root.ServerConfig()
			cfg.SetSessionStore(store)
			if revoke {
				cfg.SetRevokeGrantsOnSessionSubjectChange(true)
				cfg.SetSessionCookieDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
			}
			pipeline.Clients = []*storage_models.Client{relyingPartyClient("rp1", first), relyingPartyClient("rp2", second)}
			pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
			pipeline.BackChannelLogoutHttpClient = &http.Client{Timeout: 5 * time.Second}
			pipeline.Initialize()
			t.Cleanup(pipeline.TestServer.Close)
			pipeline.Options.ServerSideSessions.Enabled = true
			pipeline.Options.ServerSideSessions.CookieSecure = false

			var ensureErr, addErr error
			var restored string
			host := newHostServer(t, pipeline, pipeline.Server.UseWicket()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				session := godi.GetRequired[services.UserSession](hosting.ScopeFrom(r.Context()))
				store.failing.Store(true)
				ensureErr = session.EnsureSessionIdCookie(r.Context())
				store.failing.Store(false)
				addErr = session.AddClientId(r.Context(), "rp2")
				restored = session.GetSessionId()
				w.WriteHeader(http.StatusOK)
			})))

			require.NoError(t, pipeline.Login("bob"))
			idToken := issueIdentityToken(t, pipeline, "rp1")
			_, sid := identityClaims(t, idToken)

			response, err := pipeline.BrowserClient.Get(host.URL + "/account/apps")
			require.NoError(t, err)
			_ = response.Body.Close()
			require.Equal(t, http.StatusOK, response.StatusCode)
			require.EqualError(t, ensureErr, "load session: *errors.errorString")
			require.NoError(t, addErr)
			require.Equal(t, sid, restored, "the session is restored once the store is back")

			loadCallback(t, pipeline, signOut(t, pipeline, idToken))
			requireLogoutToken(t, pipeline, first, "rp1", sid)
			requireLogoutToken(t, pipeline, second, "rp2", sid)
		})
	}
}

// newEnsuringHost is a host whose own middleware, in front of wicket, calls
// EnsureSessionIdCookie on every request.
func newEnsuringHost(t *testing.T, pipeline *integration_common.WicketPipeline) *httptest.Server {
	t.Helper()
	next := pipeline.Server.UseWicket()(http.NotFoundHandler())
	return newHostServer(t, pipeline, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := hosting.ScopeFrom(r.Context())
		contextAccessor := godi.GetRequired[accessor.HttpContextAccessor](scope)
		contextAccessor.SetRequest(r)
		if responseAccessor, ok := contextAccessor.(accessor.HttpResponseWriterAccessor); ok {
			responseAccessor.SetResponseWriter(w)
		}
		if err := godi.GetRequired[services.UserSession](scope).EnsureSessionIdCookie(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// discoverWith requests discovery from host with exactly the given cookies
// and applies the cookies of the response to the browser.
func discoverWith(t *testing.T, pipeline *integration_common.WicketPipeline, host *httptest.Server, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, host.URL+integration_common.DiscoveryEndpoint, nil)
	require.NoError(t, err)
	for _, cookie := range cookies {
		request.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	response, err := (&http.Client{}).Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	pipeline.BrowserClient.Jar.SetCookies(request.URL, response.Cookies())
	return response
}

// A cross-site request carries the session cookie but not the host's
// authentication cookie. It must not end the session of the browser.
func TestCrossSiteRequestKeepsLogoutNotification(t *testing.T) {
	for name, newAssembly := range sessionAssemblies {
		t.Run(name, func(t *testing.T) {
			rp := newRelyingParty(t, http.StatusOK)
			pipeline := newAssembly(notifiedClient("rp1", rp))
			t.Cleanup(pipeline.TestServer.Close)
			host := newEnsuringHost(t, pipeline)
			require.NoError(t, pipeline.Login("bob"))
			idToken := issueIdentityToken(t, pipeline, "rp1")
			_, sid := identityClaims(t, idToken)

			response := discoverWith(t, pipeline, host, sessionCookie(t, pipeline))
			require.Empty(t, response.Header.Values("Set-Cookie"), "the session cookie is left alone")

			requireNotified(t, pipeline, signOut(t, pipeline, idToken), sid, map[string]*relyingParty{"rp1": rp})
		})
	}
}

func TestEnsureSessionRevokesGrantsOnSubjectMismatch(t *testing.T) {
	for name, tc := range map[string]struct {
		newAssembly func(...*storage_models.Client) *integration_common.WicketPipeline
		after       int
	}{
		"revocation is off": {newAssembly: newSessionPipeline, after: http.StatusOK},
		"revocation is on":  {newAssembly: newRevokingSessionPipeline, after: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			client := relyingPartyClient("rp1", nil)
			client.AccessTokenType = wicket.AccessTokenTypeReference
			pipeline := tc.newAssembly(client)
			t.Cleanup(pipeline.TestServer.Close)
			host := newEnsuringHost(t, pipeline)

			require.NoError(t, pipeline.Login("alice"))
			alice := pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, wicket.DefaultCookieAuthenticationScheme)
			require.NotNil(t, alice)

			useNewBrowser(pipeline)
			require.NoError(t, pipeline.Login("bob"))
			authorization := pipeline.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
				ClientId:     "rp1",
				ResponseType: "id_token token",
				Scope:        "openid",
				RedirectUri:  "https://rp1/callback",
				State:        "state",
				Nonce:        "nonce",
			})
			require.NotNil(t, authorization)
			token := authorization.AccessToken()
			require.NotEmpty(t, token)
			require.Equal(t, http.StatusOK, userInfoStatus(t, pipeline, token))

			// Discovery itself does not touch the session.
			response := discoverWith(t, pipeline, host, alice, sessionCookie(t, pipeline))

			require.Len(t, response.Cookies(), 2)
			require.Equal(t, sessionCookieName(pipeline), response.Cookies()[0].Name)
			require.Negative(t, response.Cookies()[0].MaxAge, "the session cookie is cleared")
			require.Equal(t, pipeline.Options.Authentication.CheckSessionCookieName+".state", response.Cookies()[1].Name)
			require.Negative(t, response.Cookies()[1].MaxAge, "the state cookie of the check session page is cleared")
			require.Equal(t, tc.after, userInfoStatus(t, pipeline, token))
		})
	}
}

func userInfoStatus(t *testing.T, pipeline *integration_common.WicketPipeline, token string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, pipeline.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := (&http.Client{}).Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode
}
