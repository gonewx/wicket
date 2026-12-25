// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dynamicscheme"
	dynamicschemes "github.com/gonewx/wicket/hosting/dynamic/schemes"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/services/mock"
)

type recordingAuthService struct {
	auth.Service
	signedOut []string
}

func (s *recordingAuthService) SignOut(_ *http.Request, _ http.ResponseWriter, scheme string, _ *auth.Properties) error {
	s.signedOut = append(s.signedOut, scheme)
	return nil
}

type defaultSignOutSchemes struct {
	auth.SchemeProvider
	name string
}

func (s defaultSignOutSchemes) GetDefaultSignOutScheme() *auth.Scheme {
	return auth.NewScheme(s.name, "handler")
}

type removalRecordingSession struct {
	services.UserSession
	removed int
	err     error
}

func (s *removalRecordingSession) RemoveSessionIdCookie() error {
	s.removed++
	return s.err
}

func TestSignOutEndsTheSessionCookieOnlyForTheDefaultScheme(t *testing.T) {
	for name, tc := range map[string]struct {
		scheme      string
		wantRemoved int
	}{
		"unnamed scheme":            {scheme: "", wantRemoved: 1},
		"default sign-out scheme":   {scheme: "cookies", wantRemoved: 1},
		"temporary external scheme": {scheme: "external", wantRemoved: 0},
	} {
		t.Run(name, func(t *testing.T) {
			inner := &recordingAuthService{}
			session := &removalRecordingSession{}
			service := NewWicketAuthenticationService(
				wicket.NewDecorator[auth.Service](inner),
				defaultSignOutSchemes{name: "cookies"},
				nil, session, discardLogger(), nil,
			)

			err := service.SignOut(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), tc.scheme, nil)

			require.NoError(t, err)
			require.Equal(t, tc.wantRemoved, session.removed)
			require.Equal(t, []string{tc.scheme}, inner.signedOut)
		})
	}
}

func TestSignOutStillDelegatesWhenTheSessionCookieCannotBeRemoved(t *testing.T) {
	inner := &recordingAuthService{}
	session := &removalRecordingSession{err: errors.New("cookie failure")}
	service := NewWicketAuthenticationService(
		wicket.NewDecorator[auth.Service](inner),
		defaultSignOutSchemes{name: "cookies"},
		nil, session, discardLogger(), nil,
	)

	require.NoError(t, service.SignOut(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", nil))
	require.Equal(t, 1, session.removed)
	require.Equal(t, []string{""}, inner.signedOut)
}

type signInRecordingAuthService struct {
	auth.Service
	signedIn []string
	err      error
}

func (s *signInRecordingAuthService) SignIn(_ *http.Request, _ http.ResponseWriter, scheme string, _ *claims.ClaimsPrincipal, _ *auth.Properties) error {
	s.signedIn = append(s.signedIn, scheme)
	return s.err
}

// signedInUser is a principal SignIn has nothing to add to.
func signedInUser() *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithClaims([]*claims.Claim{
		{Type: wicket.JwtClaimTypesSubject, Value: "alice"},
		{Type: wicket.JwtClaimTypesAuthenticationTime, Value: int64(1)},
	}))))
}

type defaultSignInSchemes struct {
	auth.SchemeProvider
	name string
}

func (s defaultSignInSchemes) GetDefaultSignInScheme() *auth.Scheme {
	return auth.NewScheme(s.name, "handler")
}

func (defaultSignInSchemes) GetRequestHandlerSchemes() ([]*auth.Scheme, error) { return nil, nil }

type noDefaultSignInScheme struct{ auth.SchemeProvider }

func (noDefaultSignInScheme) GetDefaultSignInScheme() *auth.Scheme { return nil }

type failingCreateSession struct {
	*mock.MockUserSession
	err error
}

func (s *failingCreateSession) CreateSessionId(ctx context.Context, principal *claims.ClaimsPrincipal, properties *auth.Properties) (string, error) {
	s.CreateSessionIdWasCalled = true
	return "", s.err
}

func serverSideSessions(enabled bool) *config_options.WicketOptions {
	return &config_options.WicketOptions{
		ServerSideSessions: &config_options.ServerSideSessionOptions{Enabled: enabled},
	}
}

func TestSignInEstablishesTheSessionOnlyWhenEnabledForTheDefaultScheme(t *testing.T) {
	for name, tc := range map[string]struct {
		scheme      string
		schemes     auth.SchemeProvider
		noSchemes   bool
		options     *config_options.WicketOptions
		wantCreated bool
	}{
		"enabled, named scheme, no scheme provider":          {scheme: "cookies", noSchemes: true, options: serverSideSessions(true), wantCreated: false},
		"enabled, named scheme, no default sign-in scheme":   {scheme: "cookies", schemes: noDefaultSignInScheme{}, options: serverSideSessions(true), wantCreated: false},
		"enabled, unnamed scheme, no scheme provider":        {scheme: "", noSchemes: true, options: serverSideSessions(true), wantCreated: true},
		"enabled, unnamed scheme, no default sign-in scheme": {scheme: "", schemes: noDefaultSignInScheme{}, options: serverSideSessions(true), wantCreated: false},
		"enabled, unnamed scheme":                            {scheme: "", options: serverSideSessions(true), wantCreated: true},
		"enabled, default sign-in scheme":                    {scheme: "cookies", options: serverSideSessions(true), wantCreated: true},
		"enabled, external scheme":                           {scheme: "external", options: serverSideSessions(true), wantCreated: false},
		"disabled":                                           {scheme: "", options: serverSideSessions(false), wantCreated: false},
		"no server-side session options":                     {scheme: "", options: &config_options.WicketOptions{}, wantCreated: false},
		"no options":                                         {scheme: "", options: nil, wantCreated: false},
	} {
		t.Run(name, func(t *testing.T) {
			inner := &signInRecordingAuthService{}
			session := mock.NewMockUserSession()
			var schemes auth.SchemeProvider = defaultSignInSchemes{name: "cookies"}
			switch {
			case tc.noSchemes:
				schemes = nil
			case tc.schemes != nil:
				schemes = tc.schemes
			}
			service := NewWicketAuthenticationService(
				wicket.NewDecorator[auth.Service](inner),
				schemes,
				nil, session, discardLogger(), tc.options,
			)
			principal := signedInUser()

			err := service.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), tc.scheme, principal, &auth.Properties{})

			require.NoError(t, err)
			require.Equal(t, []string{tc.scheme}, inner.signedIn)
			require.Equal(t, tc.wantCreated, session.CreateSessionIdWasCalled)
			if tc.wantCreated {
				require.Same(t, principal, session.User)
			}
		})
	}
}

func TestSignInDoesNotEstablishASessionWhenTheInnerSignInFails(t *testing.T) {
	innerErr := errors.New("sign-in failure")
	inner := &signInRecordingAuthService{err: innerErr}
	session := mock.NewMockUserSession()
	service := NewWicketAuthenticationService(
		wicket.NewDecorator[auth.Service](inner),
		defaultSignInSchemes{name: "cookies"},
		nil, session, discardLogger(), serverSideSessions(true),
	)

	err := service.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", signedInUser(), nil)

	require.Same(t, innerErr, err)
	require.False(t, session.CreateSessionIdWasCalled)
}

func TestSignInWrapsTheSessionCreationFailure(t *testing.T) {
	createErr := errors.New("store failure")
	inner := &signInRecordingAuthService{}
	session := &failingCreateSession{MockUserSession: mock.NewMockUserSession(), err: createErr}
	service := NewWicketAuthenticationService(
		wicket.NewDecorator[auth.Service](inner),
		defaultSignInSchemes{name: "cookies"},
		nil, session, discardLogger(), serverSideSessions(true),
	)

	err := service.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", signedInUser(), nil)

	require.ErrorIs(t, err, createErr)
	require.EqualError(t, err, "sign-in: create session: store failure")
	require.True(t, session.CreateSessionIdWasCalled)
	require.Equal(t, []string{""}, inner.signedIn)
}

func TestSignInWithoutAnInnerServiceDoesNothing(t *testing.T) {
	session := mock.NewMockUserSession()
	service := NewWicketAuthenticationService(nil, defaultSignInSchemes{name: "cookies"}, nil, session, discardLogger(), serverSideSessions(true))

	err := service.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "", signedInUser(), nil)

	require.NoError(t, err)
	require.False(t, session.CreateSessionIdWasCalled)
}

// failingProviderStore fails every dynamic provider lookup.
type failingProviderStore struct{ dynamicscheme.ProviderStore }

func (failingProviderStore) GetProvider(string) (*dynamicscheme.Provider, error) {
	return nil, errors.New("store failure")
}

func (failingProviderStore) AllProviders() ([]*dynamicscheme.Provider, error) {
	return nil, errors.New("store failure")
}

// signInCountingHandler counts the sign-ins that reach a handler.
type signInCountingHandler struct {
	auth.Handler
	signIns int
}

func (h *signInCountingHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}

func (h *signInCountingHandler) SignIn(*claims.ClaimsPrincipal, *auth.Properties) error {
	h.signIns++
	return nil
}

func (h *signInCountingHandler) SignOut(*auth.Properties) error { return nil }

// keyedHandlers serves handler under every key.
type keyedHandlers struct {
	godi.Provider
	handler auth.Handler
}

func (p keyedHandlers) GetKeyedService(t reflect.Type, _ any) any {
	if t != reflect.TypeFor[auth.Handler]() {
		return nil
	}
	return p.handler
}

// TestSignInWithAnEmptySchemeEstablishesTheSessionOnlyWhenTheDefaultResolves
// runs the real inner service and scheme providers.
func TestSignInWithAnEmptySchemeEstablishesTheSessionOnlyWhenTheDefaultResolves(t *testing.T) {
	for name, tc := range map[string]struct {
		defaultName string
		registered  []string
		dynamic     []string
		storeFails  bool
		wantCreated bool
	}{
		"no default configured":            {registered: []string{"cookies"}},
		"dynamic provider holds the name":  {defaultName: "ext", registered: []string{"cookies"}, dynamic: []string{"ext"}},
		"dynamic lookup fails":             {defaultName: "ext", registered: []string{"cookies"}, storeFails: true},
		"default statically registered":    {defaultName: "cookies", registered: []string{"cookies"}, wantCreated: true},
		"default registered, lookup fails": {defaultName: "cookies", registered: []string{"cookies"}, storeFails: true, wantCreated: true},
	} {
		t.Run(name, func(t *testing.T) {
			options := auth.NewOptions()
			options.DefaultSignInScheme = tc.defaultName
			registry := authcore.NewSchemeProvider(options)
			for _, scheme := range tc.registered {
				require.NoError(t, registry.AddScheme(auth.NewScheme(scheme, "handler")))
			}
			var store dynamicscheme.ProviderStore = dynamicscheme.NewMemoryStore()
			for _, scheme := range tc.dynamic {
				require.NoError(t, store.PutProvider(&dynamicscheme.Provider{Scheme: scheme, Enabled: true, Protocol: "oidc"}))
			}
			if tc.storeFails {
				store = failingProviderStore{}
			}
			schemes := dynamicschemes.NewAuthSchemeProvider(
				wicket.NewDecorator[auth.SchemeProvider](registry),
				&config_options.DynamicProviderOptions{Enabled: true},
				dynamicscheme.NewResolver(store, nil, true, time.Minute),
				discardLogger(),
			)
			handler := &signInCountingHandler{}
			inner := authcore.NewService(schemes, authcore.NewHandlerProvider(schemes, keyedHandlers{handler: handler}))
			userSession := mock.NewMockUserSession()
			session := &removalRecordingSession{UserSession: userSession}
			service := NewWicketAuthenticationService(
				wicket.NewDecorator[auth.Service](inner),
				schemes, nil, session, discardLogger(), serverSideSessions(true),
			)
			request := httptest.NewRequest(http.MethodGet, "/", nil)

			require.NoError(t, service.SignIn(request, httptest.NewRecorder(), "", signedInUser(), nil))

			wantSignIns := 0
			if tc.wantCreated {
				wantSignIns = 1
			}
			require.Equal(t, wantSignIns, handler.signIns)
			require.Equal(t, tc.wantCreated, userSession.CreateSessionIdWasCalled)
			require.Zero(t, session.removed)

			// Signing out still ends the session cookie, resolved or not.
			require.NoError(t, service.SignOut(request, httptest.NewRecorder(), "", nil))
			require.Equal(t, 1, session.removed)
		})
	}
}
