// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/facebook"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
)

const (
	upstreamSecret = "facebook-app-secret"
	upstreamToken  = "upstream-access-token"
	upstreamCode   = "upstream-authorization-code"
	elsewhereHost  = "elsewhere.example"
)

// upstream is an identity provider that runs in the process of the test. A
// request to any host but the provider's counts as sent elsewhere.
type upstream struct {
	// token and user answer the two requests; nil is a success. fail, when
	// set, fails requests before they are answered.
	token, user http.HandlerFunc
	fail        func(*http.Request) error

	mu        sync.Mutex
	elsewhere int
	// forms are the token requests that succeeded.
	forms []url.Values
}

func (u *upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == elsewhereHost {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.elsewhere++
		return nil, fmt.Errorf("a request was sent elsewhere")
	}
	if u.fail != nil {
		if err := u.fail(r); err != nil {
			return nil, err
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"upstream-user","name":"Upstream User"}`)
	})
	if u.user != nil {
		handler = u.user
	}
	if r.Method == http.MethodPost {
		handler = func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(body))
			u.mu.Lock()
			u.forms = append(u.forms, form)
			u.mu.Unlock()
			_, _ = io.WriteString(w, `{"access_token":"`+upstreamToken+`","token_type":"Bearer"}`)
		}
		if u.token != nil {
			handler = u.token
		}
	}
	recorder := httptest.NewRecorder()
	handler(recorder, r)
	response := recorder.Result()
	response.Request = r
	return response, r.Context().Err()
}

// externalOptions sets up an external scene.
type externalOptions struct {
	scene sceneOptions
	// upstream is the identity provider; nil is one without failures.
	upstream *upstream
	// options changes the options of the handler.
	options func(*facebook.Options)
	// otherCallback, when set, is the callback path of a second scheme.
	otherCallback string
}

// externalScene is a server with an external login handler. Its options are
// built for each request, as the container does.
type externalScene struct {
	*loginScene
	upstream *upstream
	external *ticketStore

	mu       sync.Mutex
	failures []error
	// failed are the properties the failures came with, received those of
	// the tickets.
	failed, received []*auth.Properties
}

type builtFacebookOptions struct {
	build func() (*facebook.Options, error)
}

func (m builtFacebookOptions) CurrentValue() (*facebook.Options, error) { return m.build() }
func (m builtFacebookOptions) Get(string) (*facebook.Options, error)    { return m.build() }

func newExternalScene(t *testing.T, o externalOptions) *externalScene {
	t.Helper()
	s := &externalScene{upstream: o.upstream, external: newTicketStore()}
	if s.upstream == nil {
		s.upstream = &upstream{}
	}
	s.external.cookie = "external"
	configure := o.scene.configure
	o.scene.configure = func(root *di.Root) {
		s.addHandler(t, root, wicket.FacebookAuthenticationScheme, o.options)
		if o.otherCallback != "" {
			s.addHandler(t, root, wicket.GoogleAuthenticationScheme, func(options *facebook.Options) { options.SetCallbackPath(o.otherCallback) })
		}
		if configure != nil {
			configure(root)
		}
	}
	s.loginScene = newLoginScene(t, o.scene)
	s.hostPages.HandleFunc("/host/challenge", func(w http.ResponseWriter, r *http.Request) {
		properties := auth.NewProperties()
		target := "/host/external?" + url.Values{"returnUrl": {r.URL.Query().Get("returnUrl")}}.Encode()
		properties.SetRedirectUri(&target)
		scheme := r.URL.Query().Get("scheme")
		if scheme == "" {
			scheme = wicket.FacebookAuthenticationScheme
		}
		if err := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context())).Challenge(r, w, scheme, properties); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	// The page a host has to have: it maps the external identity to a user.
	s.hostPages.HandleFunc("/host/external", func(w http.ResponseWriter, r *http.Request) {
		service := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context()))
		result, err := service.Authenticate(r, w, wicket.ExternalCookieAuthenticationScheme)
		if err != nil || result.Principal == nil || result.Principal.FindFirst(claims.NameIdentifier).Value != "upstream-user" {
			http.Error(w, "no external identity", http.StatusUnauthorized)
			return
		}
		user := ticketOf("alice", time.Now().Unix(), wicket.FacebookAuthenticationScheme)
		if err := service.SignIn(r, w, wicket.DefaultCookieAuthenticationScheme, user, auth.NewProperties()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("returnUrl"), http.StatusFound)
	})
	return s
}

// addHandler registers a Facebook handler that signs in to the external scheme.
func (s *externalScene) addHandler(t *testing.T, root *di.Root, scheme string, change func(*facebook.Options)) {
	t.Helper()
	cfg := root.ServerConfig()
	cfg.SetExternalFailurePath("/external-failure")
	postConfigure := godi.GetRequired[optspkg.PostConfigureOptions[*facebook.Options]](root)
	build := func() (*facebook.Options, error) {
		options := facebook.NewOptions()
		options.SetAppId("facebook-app-id")
		options.SetAppSecret(upstreamSecret)
		options.SetBackchannelHttpHandler(s.upstream)
		options.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
		events := oauthcore.NewEvents[*facebook.Options]()
		events.OnRemoteFailure = func(ctx *authevents.RemoteFailureContext[*facebook.Options]) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.failures, s.failed = append(s.failures, ctx.Failure), append(s.failed, ctx.Properties)
			return nil
		}
		events.OnTicketReceived = func(ctx *authevents.TicketReceivedContext[*facebook.Options]) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.received = append(s.received, ctx.Properties)
			return nil
		}
		options.SetEvents(events)
		if change != nil {
			change(options)
		}
		return options, postConfigure.PostConfigure(scheme, options)
	}
	cfg.SetAuthenticationHandlerProvider(scheme, func(p godi.Provider) auth.Handler {
		return facebook.NewHandler(builtFacebookOptions{build}, cfg.Logger(), godi.GetRequired[services.SystemClock](p))
	})
	cfg.SetAuthenticationHandlerProvider(wicket.ExternalCookieAuthenticationScheme, func(godi.Provider) auth.Handler {
		return &ticketHandler{store: s.external}
	})
	registry := godi.GetRequired[*authcore.SchemeProvider](root)
	require.NoError(t, registry.AddScheme(auth.NewRequestHandlerScheme(scheme, "facebook")))
	registry.TryAddScheme(auth.NewScheme(wicket.ExternalCookieAuthenticationScheme, "ticket"))
}

// inExternalBubble runs body with a clock of its own.
func inExternalBubble(t *testing.T, o externalOptions, body func(t *testing.T, s *externalScene)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { body(t, newExternalScene(t, o)) })
}

// challenge starts a login and returns the address of the provider the
// browser is sent to.
func (s *externalScene) challenge(returnUrl string) *url.URL {
	s.t.Helper()
	return locationOf(s.t, s.get("/host/challenge?"+url.Values{"returnUrl": {returnUrl}}.Encode()))
}

func locationOf(t *testing.T, response *http.Response) *url.URL {
	t.Helper()
	location, err := response.Location()
	require.NoError(t, err, "status %d", response.StatusCode)
	return location
}

func stateOf(authorization *url.URL) string { return authorization.Query().Get("state") }

func callbackAddress(state string) string {
	return sceneBase + "/signin-facebook?" + url.Values{"code": {upstreamCode}, "state": {state}}.Encode()
}

// callback comes back from the provider with state.
func (s *externalScene) callback(state string) *http.Response {
	s.t.Helper()
	return s.get(callbackAddress(state))
}

func succeeded(response *http.Response) bool {
	location, err := response.Location()
	return err == nil && location.Path == "/host/external"
}

func (s *externalScene) requireSuccess(response *http.Response) {
	s.t.Helper()
	require.True(s.t, succeeded(response), "status %d, Location %q, failure %v", response.StatusCode, response.Header.Get("Location"), s.lastFailure())
}

// requireFailure checks that response failed the login, and returns why.
func (s *externalScene) requireFailure(response *http.Response) error {
	s.t.Helper()
	require.Equal(s.t, "/external-failure", locationOf(s.t, response).Path)
	require.Equal(s.t, auth.ExternalLoginFailedError, locationOf(s.t, response).Query().Get("error"))
	failure := s.lastFailure()
	require.Error(s.t, failure)
	return failure
}

func (s *externalScene) lastFailure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failures) == 0 {
		return nil
	}
	return s.failures[len(s.failures)-1]
}

// everything is all the server logged.
func (c *logCapture) everything() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var all strings.Builder
	for _, record := range c.records {
		all.WriteString(record.String() + "\n")
	}
	return all.String()
}
