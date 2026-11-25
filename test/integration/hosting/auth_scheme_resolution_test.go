//go:build integration

// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/stretchr/testify/require"
)

// TestDefaultSchemeResolutionFromConfiguredOptions verifies that the container
// wires the configured overall default scheme name into the scheme provider,
// so every category default resolves to the registered scheme of that name
// through its fallback chain.
func TestDefaultSchemeResolutionFromConfiguredOptions(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	provider := godi.GetRequired[auth.SchemeProvider](root)
	require.NoError(t, provider.AddScheme(auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie")))

	resolvers := map[string]func() *auth.Scheme{
		"authenticate": provider.GetDefaultAuthenticateScheme,
		"challenge":    provider.GetDefaultChallengeScheme,
		"forbid":       provider.GetDefaultForbidScheme,
		"sign-in":      provider.GetDefaultSignInScheme,
		"sign-out":     provider.GetDefaultSignOutScheme,
	}
	for category, resolve := range resolvers {
		scheme := resolve()
		require.NotNil(t, scheme, "%s default must resolve", category)
		require.Equal(t, wicket.DefaultCookieAuthenticationScheme, scheme.Name, "%s default must come from configuration", category)
	}
}

// TestDefaultSchemeUnregisteredNameResolvesToNil verifies that a configured
// default name with no matching registration yields no scheme instead of an
// implicitly-chosen registered scheme.
func TestDefaultSchemeUnregisteredNameResolvesToNil(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	provider := godi.GetRequired[auth.SchemeProvider](root)
	require.NoError(t, provider.AddScheme(auth.NewScheme("other", "custom")))

	require.Nil(t, provider.GetDefaultAuthenticateScheme(), "an unregistered configured default must resolve to nil, never to another registered scheme")
}

// TestRemoveSchemeThroughOuterProvider verifies that removal reaches the static
// registry through the merging provider and releases the name for
// re-registration.
func TestRemoveSchemeThroughOuterProvider(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	provider := godi.GetRequired[auth.SchemeProvider](root)
	require.NoError(t, provider.AddScheme(auth.NewScheme("removable", "custom")))
	require.NotNil(t, provider.GetScheme("removable"))

	require.True(t, provider.RemoveScheme("removable"))
	require.Nil(t, provider.GetScheme("removable"))
	require.False(t, provider.RemoveScheme("removable"), "removing an absent scheme must report false")

	require.NoError(t, provider.AddScheme(auth.NewScheme("removable", "custom")), "a removed name must be free for re-registration")
}

// TestRequestHandlerSchemesFilterThroughRoot verifies that only schemes marked
// as request handlers are enumerated by the provider resolved from the
// container.
func TestRequestHandlerSchemesFilterThroughRoot(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	provider := godi.GetRequired[auth.SchemeProvider](root)

	plain := auth.NewScheme("plain", "custom")
	require.NoError(t, provider.AddScheme(plain))
	remote := auth.NewScheme("remote", "custom")
	remote.HandlesRequests = true
	require.NoError(t, provider.AddScheme(remote))

	schemes, err := provider.GetRequestHandlerSchemes()
	require.NoError(t, err)
	require.Len(t, schemes, 1)
	require.Equal(t, "remote", schemes[0].Name)
}

// TestAuthenticationServiceOrchestratesRegisteredScheme verifies the service
// resolved from a request scope: authenticating the built-in cookie scheme
// yields the no-result outcome of its placeholder handler, and challenge is
// rejected by that handler.
func TestAuthenticationServiceOrchestratesRegisteredScheme(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	require.NoError(t, godi.GetRequired[auth.SchemeProvider](root).AddScheme(auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie")))

	scope := root.CreateScope()
	defer scope.Close()
	service := godi.GetRequired[*authcore.Service](scope)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()

	result, err := service.Authenticate(request, response, wicket.DefaultCookieAuthenticationScheme)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.True(t, result.None, "the placeholder handler must authenticate to no result")

	err = service.Challenge(request, response, wicket.DefaultCookieAuthenticationScheme, auth.NewProperties())
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported")
}

// TestMiddlewareAnonymousRequestPassesThrough verifies the middleware over the
// real container: with the default scheme registered and its handler yielding
// no result, the request reaches the next handler with no authentication result
// on the context and the response stays untouched.
func TestMiddlewareAnonymousRequestPassesThrough(t *testing.T) {
	t.Parallel()

	root := newAuthRoot(t)
	provider := godi.GetRequired[auth.SchemeProvider](root)
	require.NoError(t, provider.AddScheme(auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie")))

	scope := root.CreateScope()
	defer scope.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var nextCalled bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		require.Nil(t, authcore.ResultFromContext(r.Context()), "a no-result authentication must not place a result on the context")
		w.WriteHeader(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), scope))
	response := httptest.NewRecorder()

	authcore.Middleware(provider, logger, "")(next).ServeHTTP(response, request)

	require.True(t, nextCalled, "the middleware must always invoke the next handler")
	require.Equal(t, http.StatusNoContent, response.Code)
}

// TestMiddlewareUnregisteredDefaultWarnsThroughRoot verifies that the scheme
// provider assembled by the container reports an unregistered default scheme to
// the middleware: the preset default warns once when it is not registered and
// not at all when it is, and every request reaches the next handler.
func TestMiddlewareUnregisteredDefaultWarnsThroughRoot(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		register bool
		want     int
	}{
		"not registered": {register: false, want: 1},
		"registered":     {register: true, want: 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := newAuthRoot(t)
			provider := godi.GetRequired[auth.SchemeProvider](root)
			if tc.register {
				require.NoError(t, provider.AddScheme(auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie")))
			}
			scope := root.CreateScope()
			defer scope.Close()

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			nextCalls := 0
			pipeline := authcore.Middleware(provider, logger, "")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ }))

			const requests = 3
			for range requests {
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				request = request.WithContext(hosting.ContextWithScope(request.Context(), scope))
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}

			require.Equal(t, requests, nextCalls, "every request must reach the next handler")
			logs := logBuf.String()
			warning := `msg="default authentication skipped" scheme=` + wicket.DefaultCookieAuthenticationScheme +
				` error="configured default authentication scheme is not registered"`
			require.Equal(t, tc.want, strings.Count(logs, warning), "log: %s", logs)
			require.Equal(t, tc.want, strings.Count(logs, "configured default authentication scheme is not registered"), "log: %s", logs)
		})
	}
}

// TestServiceUnregisteredDefaultErrorsThroughRoot verifies that the
// auth.Service assembled by the container returns the unregistered-default
// error of every operation called with an empty scheme.
func TestServiceUnregisteredDefaultErrorsThroughRoot(t *testing.T) {
	t.Parallel()

	cases := map[string]func(auth.Service, *http.Request, http.ResponseWriter) error{
		"challenge": func(s auth.Service, r *http.Request, w http.ResponseWriter) error {
			return s.Challenge(r, w, "", auth.NewProperties())
		},
		"forbid": func(s auth.Service, r *http.Request, w http.ResponseWriter) error {
			return s.Forbid(r, w, "", auth.NewProperties())
		},
		"sign-in": func(s auth.Service, r *http.Request, w http.ResponseWriter) error {
			return s.SignIn(r, w, "", claims.NewClaimsPrincipal(), auth.NewProperties())
		},
		"sign-out": func(s auth.Service, r *http.Request, w http.ResponseWriter) error {
			return s.SignOut(r, w, "", auth.NewProperties())
		},
	}
	for verb, run := range cases {
		t.Run(verb, func(t *testing.T) {
			t.Parallel()

			root := newAuthRoot(t)
			scope := root.CreateScope()
			defer scope.Close()
			service := godi.GetRequired[auth.Service](scope)

			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), scope))
			err := run(service, request, httptest.NewRecorder())

			require.ErrorIs(t, err, wicket.InvalidOperationException)
			require.ErrorContains(t, err, `default `+verb+` scheme "`+wicket.DefaultCookieAuthenticationScheme+`"`)
		})
	}
}
