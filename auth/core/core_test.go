// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/stretchr/testify/require"
)

// requestHandlerSpy is an auth.RequestHandler test double. It reports ownership
// of the request through should, records HandleRequest invocations, and — when
// it handles — writes a status through the response captured at Initialize, so a
// test can assert both the short-circuit and that the response came from the
// handler rather than downstream.
type requestHandlerSpy struct {
	should      bool
	handled     bool
	handleErr   error
	handleCalls int
	response    http.ResponseWriter
}

func (h *requestHandlerSpy) Initialize(_ *http.Request, w http.ResponseWriter, _ *auth.Scheme) error {
	h.response = w
	return nil
}
func (h *requestHandlerSpy) Authenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (h *requestHandlerSpy) Challenge(*auth.Properties) error    { return nil }
func (h *requestHandlerSpy) Forbid(*auth.Properties) error       { return nil }
func (h *requestHandlerSpy) ShouldHandleRequest() bool           { return h.should }
func (h *requestHandlerSpy) HandleRequest() (bool, error) {
	h.handleCalls++
	if h.handled && h.response != nil {
		h.response.WriteHeader(http.StatusFound)
	}
	return h.handled, h.handleErr
}

var _ auth.RequestHandler = (*requestHandlerSpy)(nil)

// plainHandler is an auth.Handler double that deliberately does not implement
// auth.RequestHandler, standing in for a scheme registered as a request
// handler whose resolved handler misses the contract.
type plainHandler struct{}

func (plainHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error { return nil }
func (plainHandler) Authenticate() (*auth.Result, error)                               { return auth.NoResult(), nil }
func (plainHandler) Challenge(*auth.Properties) error                                  { return nil }
func (plainHandler) Forbid(*auth.Properties) error                                     { return nil }

// TestMiddlewareRequestHandlerDispatch covers the callback dispatch: a scheme
// marked as a request handler is enumerated after the default authenticate
// pass, resolved through the request scope, and driven when it owns the
// request; a handled request short-circuits the pipeline, a resolution or
// contract failure passes through to the downstream pipeline, and a leg that
// owns the request but fails to process it terminates with a definite failure
// response rather than falling through.
func TestMiddlewareRequestHandlerDispatch(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		registerScheme  bool // register the "ext" request-handler scheme
		registerFactory bool // provide a factory for it (false => resolution error)
		nonConforming   bool // factory yields a handler missing auth.RequestHandler
		should          bool
		handled         bool
		handleErr       error
		failurePath     string // middleware failure-redirect path ("" => 500)
		wantNextCalled  bool
		wantHandleCalls int
		wantStatus      int    // asserted only when non-zero
		wantLocation    string // redirect Location; asserted only when non-empty
		wantWarn        bool
	}{
		"handled short-circuits": {
			registerScheme: true, registerFactory: true, should: true, handled: true,
			wantNextCalled: false, wantHandleCalls: 1, wantStatus: http.StatusFound,
		},
		"not owned passes through": {
			registerScheme: true, registerFactory: true, should: false,
			wantNextCalled: true, wantHandleCalls: 0,
		},
		"resolution error passes through and warns": {
			registerScheme: true, registerFactory: false,
			wantNextCalled: true, wantHandleCalls: 0, wantWarn: true,
		},
		"non-conforming handler passes through and warns": {
			registerScheme: true, registerFactory: true, nonConforming: true,
			wantNextCalled: true, wantHandleCalls: 0, wantWarn: true,
		},
		"no request-handler scheme passes through": {
			registerScheme: false, registerFactory: false,
			wantNextCalled: true, wantHandleCalls: 0,
		},
		// A leg that owns the request but errors before writing terminates
		// the request. With no failure path configured the terminal response
		// is a 500, never a fall-through to the downstream 404.
		"processing error without handling writes 500 and warns": {
			registerScheme: true, registerFactory: true, should: true,
			handleErr:      errors.New("token exchange failed"),
			wantNextCalled: false, wantHandleCalls: 1, wantStatus: http.StatusInternalServerError, wantWarn: true,
		},
		// The same failure with a configured path redirects there carrying the
		// neutral error code instead of writing a 500.
		"processing error without handling redirects to configured failure path": {
			registerScheme: true, registerFactory: true, should: true,
			handleErr:      errors.New("token exchange failed"),
			failurePath:    "/account/login-failed",
			wantNextCalled: false, wantHandleCalls: 1, wantStatus: http.StatusFound,
			wantLocation: "/account/login-failed?error=" + auth.ExternalLoginFailedError, wantWarn: true,
		},
		// A handled leg already wrote its response, so a post-write error must
		// not be written over — the handler's status stands even with a path
		// configured.
		"processing error while handled warns and still short-circuits": {
			registerScheme: true, registerFactory: true, should: true, handled: true,
			handleErr: errors.New("post-write failure"), failurePath: "/account/login-failed",
			wantNextCalled: false, wantHandleCalls: 1, wantStatus: http.StatusFound, wantWarn: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			provider := newKeyedProvider()
			spy := &requestHandlerSpy{should: tc.should, handled: tc.handled, handleErr: tc.handleErr}
			if tc.registerScheme {
				if err := schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")); err != nil {
					t.Fatalf("AddScheme: %v", err)
				}
			} else {
				// A plain scheme must NOT be enumerated by GetRequestHandlerSchemes.
				if err := schemes.AddScheme(auth.NewScheme("plain", "handler")); err != nil {
					t.Fatalf("AddScheme: %v", err)
				}
			}
			if tc.registerFactory {
				if tc.nonConforming {
					provider.factories["ext"] = func() auth.Handler { return plainHandler{} }
				} else {
					provider.factories["ext"] = func() auth.Handler { return spy }
				}
			}
			handlers := NewHandlerProvider(schemes, provider)
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)

			nextCalled := false
			downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
			})

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			middleware := Middleware(schemes, logger, tc.failurePath)
			request := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			response := httptest.NewRecorder()

			middleware(downstream).ServeHTTP(response, request)

			require.Equal(t, tc.wantNextCalled, nextCalled, "downstream reach")
			require.Equal(t, tc.wantHandleCalls, spy.handleCalls, "HandleRequest calls")
			if tc.wantStatus != 0 {
				require.Equal(t, tc.wantStatus, response.Code, "handler-written status")
			}
			if tc.wantLocation != "" {
				require.Equal(t, tc.wantLocation, response.Header().Get("Location"), "failure redirect Location")
			}
			if tc.wantWarn {
				require.Contains(t, strings.ToLower(logBuf.String()), "warn", "expected a warning log")
			} else {
				require.Zero(t, logBuf.Len(), "unexpected log output: %s", logBuf.String())
			}
		})
	}
}

// signCaptureHandler records sign-in and sign-out invocations so a test can
// assert the service routed to it.
type signCaptureHandler struct {
	signedIn  bool
	signedOut bool
}

func (h *signCaptureHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}
func (h *signCaptureHandler) Authenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (h *signCaptureHandler) Challenge(*auth.Properties) error    { return nil }
func (h *signCaptureHandler) Forbid(*auth.Properties) error       { return nil }
func (h *signCaptureHandler) SignIn(*claims.ClaimsPrincipal, *auth.Properties) error {
	h.signedIn = true
	return nil
}
func (h *signCaptureHandler) SignOut(*auth.Properties) error { h.signedOut = true; return nil }

// TestServiceEmptySchemeResolvesToDefault verifies that sign-in and sign-out with
// an empty scheme resolve to the configured default sign-in / sign-out scheme
// rather than no-op. Callers that sign the app in after an external login pass an
// empty scheme expecting the default cookie handler to receive it.
func TestServiceEmptySchemeResolvesToDefault(t *testing.T) {
	t.Parallel()

	options := auth.NewOptions()
	options.DefaultSignInScheme = "appcookie"
	options.DefaultSignOutScheme = "appcookie"
	schemes := NewSchemeProvider(options)
	if err := schemes.AddScheme(auth.NewScheme("appcookie", "cookie")); err != nil {
		t.Fatalf("AddScheme: %v", err)
	}

	spy := &signCaptureHandler{}
	provider := newKeyedProvider()
	provider.factories["appcookie"] = func() auth.Handler { return spy }
	service := NewService(schemes, NewHandlerProvider(schemes, provider))

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()

	require.NoError(t, service.SignIn(r, w, "", claims.NewClaimsPrincipal(), auth.NewProperties()))
	require.True(t, spy.signedIn, "empty sign-in scheme must resolve to the default sign-in scheme")

	require.NoError(t, service.SignOut(r, w, "", auth.NewProperties()))
	require.True(t, spy.signedOut, "empty sign-out scheme must resolve to the default sign-out scheme")
}

// TestMiddlewarePublishesAuthenticatedRequestToAccessor verifies that a
// successful default-scheme authentication is written back to the scope's
// HttpContextAccessor so scoped services reading the request through it see
// the result, and that a scope without an accessor still passes through.
func TestMiddlewarePublishesAuthenticatedRequestToAccessor(t *testing.T) {
	t.Parallel()

	for name, withAccessor := range map[string]bool{
		"accessor present": true,
		"accessor absent":  false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := auth.NewOptions()
			options.DefaultScheme = "def"
			schemes := NewSchemeProvider(options)
			if err := schemes.AddScheme(auth.NewScheme("def", "handler")); err != nil {
				t.Fatalf("AddScheme: %v", err)
			}
			principal := claims.NewClaimsPrincipal()
			provider := newKeyedProvider()
			provider.factories["def"] = func() auth.Handler {
				return &spyHandler{result: &auth.Result{Principal: principal}}
			}
			handlers := NewHandlerProvider(schemes, provider)
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)

			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))

			acc := accessor.NewDefaultHttpContextAccessor()
			if withAccessor {
				acc.SetRequest(request)
				provider.services[reflect.TypeFor[accessor.HttpContextAccessor]()] = accessor.HttpContextAccessor(acc)
			}

			reached := false
			var viaContext, viaAccessor *auth.Result
			downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				viaContext = ResultFromContext(r.Context())
				if withAccessor {
					viaAccessor = ResultFromContext(acc.Request().Context())
				}
			})

			Middleware(schemes, nil, "")(downstream).ServeHTTP(httptest.NewRecorder(), request)

			require.True(t, reached, "downstream must be reached")
			require.NotNil(t, viaContext, "downstream request must carry the result")
			if withAccessor {
				require.NotNil(t, viaAccessor, "accessor request must carry the result")
				require.Same(t, principal, viaAccessor.Principal)
			}
		})
	}
}

// TestMiddlewareRequestHandlerWarningsDeduplicated verifies that the wiring
// diagnostics of the request-handler dispatch are logged once per middleware
// instance and per cause — a missing scope once, a missing HandlerProvider
// once, a contract mismatch once per scheme — while every request still passes
// through to downstream, and that a pipeline without request-handler schemes
// logs nothing even without a scope.
func TestMiddlewareRequestHandlerWarningsDeduplicated(t *testing.T) {
	t.Parallel()
	const (
		noScope     = "no scope"     // request without a service scope
		noHandlers  = "no handlers"  // scope without auth.HandlerProvider
		withHandler = "with handler" // scope exposing auth.HandlerProvider
	)
	cases := map[string]struct {
		requestHandlerSchemes []string // non-conforming request-handler schemes; none => a plain scheme
		requests              []string // request kinds, served in order by one middleware instance
		wantWarnings          map[string]int
	}{
		"contract mismatch warns once per scheme": {
			requestHandlerSchemes: []string{"ext", "ext2"},
			requests:              []string{withHandler, withHandler},
			wantWarnings: map[string]int{
				`msg="request-handler contract not implemented" scheme=ext `:  1,
				`msg="request-handler contract not implemented" scheme=ext2 `: 1,
			},
		},
		"missing scope warns once": {
			requestHandlerSchemes: []string{"ext"},
			requests:              []string{noScope, noScope},
			wantWarnings:          map[string]int{"request has no service scope": 1},
		},
		"missing handler provider warns once": {
			requestHandlerSchemes: []string{"ext"},
			requests:              []string{noHandlers, noHandlers},
			wantWarnings:          map[string]int{"request scope has no auth.HandlerProvider": 1},
		},
		"both missing causes warn once each": {
			requestHandlerSchemes: []string{"ext"},
			requests:              []string{noScope, noHandlers, noScope, noHandlers},
			wantWarnings: map[string]int{
				"request has no service scope":              1,
				"request scope has no auth.HandlerProvider": 1,
			},
		},
		"no request-handler scheme without scope is silent": {
			requests: []string{noScope, noScope},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			withHandlers := newKeyedProvider()
			for _, scheme := range tc.requestHandlerSchemes {
				require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme(scheme, "handler")))
				withHandlers.factories[scheme] = func() auth.Handler { return plainHandler{} }
			}
			if len(tc.requestHandlerSchemes) == 0 {
				require.NoError(t, schemes.AddScheme(auth.NewScheme("plain", "handler")))
			}
			handlers := NewHandlerProvider(schemes, withHandlers)
			withHandlers.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)
			withoutHandlers := newKeyedProvider()

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			nextCalls := 0
			downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
			pipeline := Middleware(schemes, logger, "")(downstream)

			for _, kind := range tc.requests {
				request := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
				switch kind {
				case noHandlers:
					request = request.WithContext(hosting.ContextWithScope(request.Context(), withoutHandlers))
				case withHandler:
					request = request.WithContext(hosting.ContextWithScope(request.Context(), withHandlers))
				}
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}

			require.Equal(t, len(tc.requests), nextCalls, "every request must reach downstream")
			logs := logBuf.String()
			if len(tc.wantWarnings) == 0 {
				require.Zero(t, logBuf.Len(), "unexpected log output: %s", logs)
				return
			}
			total := 0
			for text, want := range tc.wantWarnings {
				require.Equal(t, want, strings.Count(logs, text), "occurrences of %q in log: %s", text, logs)
				total += want
			}
			require.Equal(t, total, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
		})
	}
}

// initFailingHandler is an auth.Handler whose Initialize always fails.
type initFailingHandler struct{ plainHandler }

func (initFailingHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return errors.New("initialize failed")
}

// TestMiddlewareHandlerNotRegisteredWarnsOnce verifies that a request-handler
// scheme registered without a keyed handler — a constant wiring error matched
// by ErrHandlerNotRegistered — is warned once per scheme and middleware
// instance, while any other resolution failure (a failing Initialize) is
// still warned on every request.
func TestMiddlewareHandlerNotRegisteredWarnsOnce(t *testing.T) {
	t.Parallel()

	const requests = 3
	cases := map[string]struct {
		factories map[string]func() auth.Handler // keyed handlers; a scheme missing here is not registered
		schemes   []string
		want      map[string]int // log substring -> occurrences
	}{
		"handler not registered warns once per scheme": {
			schemes: []string{"ext", "ext2"},
			want: map[string]int{
				`msg="request-handler resolution failed" scheme=ext `:  1,
				`msg="request-handler resolution failed" scheme=ext2 `: 1,
			},
		},
		"initialize failure warns on every request": {
			schemes:   []string{"ext"},
			factories: map[string]func() auth.Handler{"ext": func() auth.Handler { return initFailingHandler{} }},
			want: map[string]int{
				`msg="request-handler resolution failed" scheme=ext error="initialize failed"`: requests,
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			provider := newKeyedProvider()
			for _, scheme := range tc.schemes {
				require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme(scheme, "handler")))
			}
			for scheme, factory := range tc.factories {
				provider.factories[scheme] = factory
			}
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			nextCalls := 0
			downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
			pipeline := Middleware(schemes, logger, "")(downstream)

			for range requests {
				request := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
				request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}

			require.Equal(t, requests, nextCalls, "every request must reach downstream")
			logs := logBuf.String()
			total := 0
			for text, want := range tc.want {
				require.Equal(t, want, strings.Count(logs, text), "occurrences of %q in log: %s", text, logs)
				total += want
			}
			require.Equal(t, total, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
		})
	}

	// The dedupe is per middleware instance: two instances on the same
	// SchemeProvider and logger each warn once for the scheme.
	t.Run("dedupe is per middleware instance", func(t *testing.T) {
		t.Parallel()

		schemes := NewSchemeProvider(auth.NewOptions())
		require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
		provider := newKeyedProvider()
		provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		for range 2 {
			request := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			Middleware(schemes, logger, "")(downstream).ServeHTTP(httptest.NewRecorder(), request)
		}

		logs := logBuf.String()
		require.Equal(t, 2, strings.Count(logs, `msg="request-handler resolution failed" scheme=ext `), "log: %s", logs)
	})
}

// TestMiddlewareDefaultAuthenticateSkippedWarnsOnce locks the diagnostics of a
// default authenticate pass skipped for a missing service scope or a missing
// auth.HandlerProvider: once per cause and scheme, separately from the
// request-handler dispatch, with every request still reaching downstream.
func TestMiddlewareDefaultAuthenticateSkippedWarnsOnce(t *testing.T) {
	t.Parallel()

	const (
		noScope    = "no scope"    // request without a service scope
		noHandlers = "no handlers" // scope without auth.HandlerProvider

		scopeWarning    = `msg="default authentication skipped" scheme=authn error="request has no service scope"`
		handlersWarning = `msg="default authentication skipped" scheme=authn error="request scope has no auth.HandlerProvider"`
	)
	cases := map[string]struct {
		noDefault      bool     // leave the default authenticate scheme unset
		requestHandler bool     // register authn as a request-handler scheme
		nilLogger      bool     // run without a logger
		requests       []string // request kinds, served in order by one middleware instance
		want           map[string]int
	}{
		"missing scope warns once": {
			requests: []string{noScope, noScope},
			want:     map[string]int{scopeWarning: 1},
		},
		"missing handler provider warns once": {
			requests: []string{noHandlers, noHandlers},
			want:     map[string]int{handlersWarning: 1},
		},
		"both causes warn once each": {
			requests: []string{noScope, noHandlers, noScope, noHandlers},
			want:     map[string]int{scopeWarning: 1, handlersWarning: 1},
		},
		"default pass and dispatch dedupe separately": {
			requestHandler: true,
			requests:       []string{noScope, noHandlers, noScope, noHandlers},
			want: map[string]int{
				scopeWarning:    1,
				handlersWarning: 1,
				`msg="request-handler dispatch skipped" scheme="" error="request has no service scope"`:              1,
				`msg="request-handler dispatch skipped" scheme="" error="request scope has no auth.HandlerProvider"`: 1,
			},
		},
		"no default scheme is silent": {
			noDefault: true,
			requests:  []string{noScope, noScope},
		},
		"nil logger does not panic": {
			nilLogger: true,
			requests:  []string{noScope, noHandlers},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := auth.NewOptions()
			if !tc.noDefault {
				options.DefaultAuthenticateScheme = "authn"
			}
			schemes := NewSchemeProvider(options)
			scheme := auth.NewScheme("authn", "handler")
			if tc.requestHandler {
				scheme = auth.NewRequestHandlerScheme("authn", "handler")
			}
			require.NoError(t, schemes.AddScheme(scheme))
			require.Equal(t, tc.noDefault, schemes.GetDefaultAuthenticateScheme() == nil)
			withoutHandlers := newKeyedProvider()

			var logBuf bytes.Buffer
			var logger *slog.Logger
			if !tc.nilLogger {
				logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			}
			nextCalls := 0
			downstream := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				require.Nil(t, ResultFromContext(r.Context()), "request must proceed anonymously")
				nextCalls++
			})
			pipeline := Middleware(schemes, logger, "")(downstream)

			for _, kind := range tc.requests {
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				if kind == noHandlers {
					request = request.WithContext(hosting.ContextWithScope(request.Context(), withoutHandlers))
				}
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}

			require.Equal(t, len(tc.requests), nextCalls, "every request must reach downstream")
			logs := logBuf.String()
			total := 0
			for text, want := range tc.want {
				require.Equal(t, want, strings.Count(logs, text), "occurrences of %q in log: %s", text, logs)
				total += want
			}
			require.Equal(t, total, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
		})
	}

	// The dedupe is per scheme: when the default scheme changes between
	// requests, one middleware instance warns once per cause for each scheme.
	t.Run("dedupe is per scheme", func(t *testing.T) {
		t.Parallel()

		options := auth.NewOptions()
		schemes := NewSchemeProvider(options)
		names := []string{"authn", "authn2"}
		for _, name := range names {
			require.NoError(t, schemes.AddScheme(auth.NewScheme(name, "handler")))
		}
		withoutHandlers := newKeyedProvider()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		nextCalls := 0
		downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
		pipeline := Middleware(schemes, logger, "")(downstream)
		for range 2 {
			for _, name := range names {
				options.DefaultAuthenticateScheme = name
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
				request = request.WithContext(hosting.ContextWithScope(request.Context(), withoutHandlers))
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}
		}

		require.Equal(t, 8, nextCalls, "every request must reach downstream")
		logs := logBuf.String()
		for _, name := range names {
			for _, cause := range []string{"request has no service scope", "request scope has no auth.HandlerProvider"} {
				text := `msg="default authentication skipped" scheme=` + name + ` error="` + cause + `"`
				require.Equal(t, 1, strings.Count(logs, text), "occurrences of %q in log: %s", text, logs)
			}
		}
		require.Equal(t, 4, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
	})
}

// TestMiddlewareDefaultAuthenticateNotRegisteredWarnsOnce verifies that, in the
// default authenticate pass, a default authenticate scheme registered without
// a keyed handler (ErrHandlerNotRegistered) is warned once per scheme and
// middleware instance, while any other resolution failure (a failing
// Initialize) is still warned on every request. Every request proceeds
// anonymously to the downstream handler.
func TestMiddlewareDefaultAuthenticateNotRegisteredWarnsOnce(t *testing.T) {
	t.Parallel()

	const requests = 3
	newSchemes := func(t *testing.T) auth.SchemeProvider {
		t.Helper()
		options := auth.NewOptions()
		options.DefaultAuthenticateScheme = "authn"
		schemes := NewSchemeProvider(options)
		require.NoError(t, schemes.AddScheme(auth.NewScheme("authn", "handler")))
		return schemes
	}
	cases := map[string]struct {
		factory func() auth.Handler // keyed handler for "authn"; nil leaves it unregistered
		want    map[string]int      // log substring -> occurrences
	}{
		"handler not registered warns once": {
			want: map[string]int{
				`msg="authentication handler resolution failed" scheme=authn error="no authentication handler registered`: 1,
			},
		},
		"initialize failure warns on every request": {
			factory: func() auth.Handler { return initFailingHandler{} },
			want: map[string]int{
				`msg="authentication handler resolution failed" scheme=authn error="initialize failed"`: requests,
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := newSchemes(t)
			provider := newKeyedProvider()
			if tc.factory != nil {
				provider.factories["authn"] = tc.factory
			}
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			nextCalls := 0
			downstream := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				require.Nil(t, ResultFromContext(r.Context()), "request must proceed anonymously")
				nextCalls++
			})
			pipeline := Middleware(schemes, logger, "")(downstream)

			for range requests {
				request := httptest.NewRequest(http.MethodGet, "/", nil)
				request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
				pipeline.ServeHTTP(httptest.NewRecorder(), request)
			}

			require.Equal(t, requests, nextCalls, "every request must reach downstream")
			logs := logBuf.String()
			total := 0
			for text, want := range tc.want {
				require.Equal(t, want, strings.Count(logs, text), "occurrences of %q in log: %s", text, logs)
				total += want
			}
			require.Equal(t, total, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
		})
	}

	// The dedupe is per middleware instance: two instances on the same
	// SchemeProvider and logger each warn once for the scheme.
	t.Run("dedupe is per middleware instance", func(t *testing.T) {
		t.Parallel()

		schemes := newSchemes(t)
		provider := newKeyedProvider()
		provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		nextCalls := 0
		downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
		for range 2 {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			Middleware(schemes, logger, "")(downstream).ServeHTTP(httptest.NewRecorder(), request)
		}

		require.Equal(t, 2, nextCalls, "every request must reach downstream")
		logs := logBuf.String()
		require.Equal(t, 2, strings.Count(logs, `msg="authentication handler resolution failed" scheme=authn `), "log: %s", logs)
		require.Equal(t, 2, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
	})

	// The default pass and the request-handler dispatch dedupe on their own: a
	// request-handler scheme that is also the default authenticate scheme,
	// with no keyed handler, warns once in each leg, neither suppressing the
	// other.
	t.Run("default pass and dispatch dedupe separately", func(t *testing.T) {
		t.Parallel()

		options := auth.NewOptions()
		options.DefaultAuthenticateScheme = "ext"
		schemes := NewSchemeProvider(options)
		require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
		provider := newKeyedProvider()
		provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		nextCalls := 0
		downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
		pipeline := Middleware(schemes, logger, "")(downstream)
		for range requests {
			request := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			pipeline.ServeHTTP(httptest.NewRecorder(), request)
		}

		require.Equal(t, requests, nextCalls, "every request must reach downstream")
		logs := logBuf.String()
		require.Equal(t, 1, strings.Count(logs, `msg="authentication handler resolution failed" scheme=ext `), "log: %s", logs)
		require.Equal(t, 1, strings.Count(logs, `msg="request-handler resolution failed" scheme=ext `), "log: %s", logs)
		require.Equal(t, 2, strings.Count(logs, "level=WARN"), "unexpected extra warnings: %s", logs)
	})
}

// plainSchemeProvider exposes only the auth.SchemeProvider methods, hiding the
// optional unregistered-default reporting of the wrapped provider.
type plainSchemeProvider struct{ auth.SchemeProvider }

// TestMiddlewareUnregisteredDefaultWarnsOnce verifies that a configured default
// authenticate scheme name with no registered scheme is warned once per
// middleware instance, that other configurations do not warn, and that every
// request reaches downstream.
func TestMiddlewareUnregisteredDefaultWarnsOnce(t *testing.T) {
	t.Parallel()

	const requests = 3
	warning := func(name string) string {
		return `msg="default authentication skipped" scheme=` + name +
			` error="configured default authentication scheme is not registered"`
	}
	newSchemes := func(t *testing.T, defaultAuthenticate, defaultScheme string) auth.SchemeProvider {
		t.Helper()
		options := auth.NewOptions()
		options.DefaultAuthenticateScheme = defaultAuthenticate
		options.DefaultScheme = defaultScheme
		schemes := NewSchemeProvider(options)
		require.NoError(t, schemes.AddScheme(auth.NewScheme("cookie", "handler")))
		return schemes
	}
	provider := newKeyedProvider()
	provider.factories["cookie"] = func() auth.Handler { return plainHandler{} }
	provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(
		NewHandlerProvider(newSchemes(t, "", ""), provider))
	serve := func(pipeline http.Handler) {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
		pipeline.ServeHTTP(httptest.NewRecorder(), request)
	}

	cases := map[string]struct {
		defaultAuthenticate string
		defaultScheme       string
		hideReporter        bool
		nilLogger           bool
		wantName            string // empty: no warning
	}{
		"DefaultAuthenticateScheme unregistered":  {defaultAuthenticate: "cokie", wantName: "cokie"},
		"DefaultScheme unregistered":              {defaultScheme: "cokie", wantName: "cokie"},
		"authenticate name shadows DefaultScheme": {defaultAuthenticate: "cokie", defaultScheme: "cookie", wantName: "cokie"},
		"not configured":                          {},
		"DefaultAuthenticateScheme registered":    {defaultAuthenticate: "cookie"},
		"DefaultScheme registered":                {defaultScheme: "cookie"},
		"unused DefaultScheme unregistered":       {defaultAuthenticate: "cookie", defaultScheme: "cokie"},
		"provider without the optional interface": {defaultAuthenticate: "cokie", hideReporter: true},
		"nil logger does not panic":               {defaultAuthenticate: "cokie", nilLogger: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := newSchemes(t, tc.defaultAuthenticate, tc.defaultScheme)
			if tc.hideReporter {
				schemes = plainSchemeProvider{schemes}
			}
			var logBuf bytes.Buffer
			var logger *slog.Logger
			if !tc.nilLogger {
				logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			}
			nextCalls := 0
			pipeline := Middleware(schemes, logger, "")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				require.Nil(t, ResultFromContext(r.Context()), "request must proceed anonymously")
				nextCalls++
			}))
			for range requests {
				serve(pipeline)
			}

			require.Equal(t, requests, nextCalls, "every request must reach downstream")
			logs := logBuf.String()
			want := 0
			if tc.wantName != "" {
				want = 1
				require.Contains(t, logs, warning(tc.wantName))
			}
			require.Equal(t, want, strings.Count(logs, "level=WARN"), "log: %s", logs)
		})
	}

	t.Run("dedupe is per middleware instance", func(t *testing.T) {
		t.Parallel()

		schemes := newSchemes(t, "cokie", "")
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		nextCalls := 0
		downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ })
		for range 2 {
			pipeline := Middleware(schemes, logger, "")(downstream)
			for range requests {
				serve(pipeline)
			}
		}

		require.Equal(t, 2*requests, nextCalls)
		require.Equal(t, 2, strings.Count(logBuf.String(), warning("cokie")), "log: %s", logBuf.String())
		require.Equal(t, 2, strings.Count(logBuf.String(), "level=WARN"), "log: %s", logBuf.String())
	})

	t.Run("concurrent requests warn once", func(t *testing.T) {
		t.Parallel()

		const workers = 32
		// The barrier holds every request inside the provider query until all
		// have arrived, so all of them pass the fast-path check and compete.
		schemes := &barrierSchemeProvider{SchemeProvider: newSchemes(t, "cokie", "")}
		schemes.arrived.Add(workers)
		var logBuf bytes.Buffer // slog.TextHandler serializes writes
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		var nextCalls atomic.Int32
		pipeline := Middleware(schemes, logger, "")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls.Add(1) }))
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() { serve(pipeline) })
		}
		wg.Wait()
		serve(pipeline) // deduplicated: must not query the provider again

		require.EqualValues(t, workers+1, nextCalls.Load())
		require.EqualValues(t, workers, schemes.queries.Load(), "no query after the warning")
		require.Equal(t, 1, strings.Count(logBuf.String(), warning("cokie")), "log: %s", logBuf.String())
		require.Equal(t, 1, strings.Count(logBuf.String(), "level=WARN"), "log: %s", logBuf.String())
	})
}

// barrierSchemeProvider counts unregistered-default queries and blocks each one
// until the expected number has arrived.
type barrierSchemeProvider struct {
	auth.SchemeProvider
	arrived sync.WaitGroup
	queries atomic.Int32
}

func (p *barrierSchemeProvider) UnregisteredDefaultAuthenticateScheme() string {
	p.queries.Add(1)
	p.arrived.Done()
	p.arrived.Wait()
	return p.SchemeProvider.(unregisteredDefaultReporter).UnregisteredDefaultAuthenticateScheme()
}

// TestHandlerProviderNotRegisteredSentinel verifies that a registered scheme
// without a keyed handler yields an error matching ErrHandlerNotRegistered
// with the established message.
func TestHandlerProviderNotRegisteredSentinel(t *testing.T) {
	t.Parallel()

	schemes := NewSchemeProvider(auth.NewOptions())
	require.NoError(t, schemes.AddScheme(auth.NewScheme("ext", "handler")))
	handlers := NewHandlerProvider(schemes, newKeyedProvider())

	handler, err := handlers.GetHandler(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), "ext")

	require.Nil(t, handler)
	require.ErrorIs(t, err, ErrHandlerNotRegistered)
	require.EqualError(t, err, `no authentication handler registered for scheme "ext"`)
}

// verbCaptureHandler records authenticate, challenge and forbid invocations so
// a test can assert which scheme the service routed each verb to.
type verbCaptureHandler struct {
	authenticated bool
	challenged    bool
	forbidden     bool
}

func (h *verbCaptureHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}
func (h *verbCaptureHandler) Authenticate() (*auth.Result, error) {
	h.authenticated = true
	return auth.NoResult(), nil
}
func (h *verbCaptureHandler) Challenge(*auth.Properties) error { h.challenged = true; return nil }
func (h *verbCaptureHandler) Forbid(*auth.Properties) error    { h.forbidden = true; return nil }

// TestServiceEmptySchemeVerbsResolveToDefault verifies that authenticate,
// challenge and forbid with an empty scheme resolve to their own configured
// default scheme, symmetric with sign-in and sign-out, and stay a no-op when
// no default is configured.
func TestServiceEmptySchemeVerbsResolveToDefault(t *testing.T) {
	t.Parallel()

	t.Run("routes to each verb's default", func(t *testing.T) {
		t.Parallel()

		options := auth.NewOptions()
		options.DefaultAuthenticateScheme = "authn"
		options.DefaultChallengeScheme = "chal"
		options.DefaultForbidScheme = "forb"
		schemes := NewSchemeProvider(options)
		spies := map[string]*verbCaptureHandler{}
		provider := newKeyedProvider()
		for _, name := range []string{"authn", "chal", "forb"} {
			require.NoError(t, schemes.AddScheme(auth.NewScheme(name, "handler")))
			spy := &verbCaptureHandler{}
			spies[name] = spy
			provider.factories[name] = func() auth.Handler { return spy }
		}
		service := NewService(schemes, NewHandlerProvider(schemes, provider))

		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()

		_, err := service.Authenticate(r, w, "")
		require.NoError(t, err)
		require.NoError(t, service.Challenge(r, w, "", auth.NewProperties()))
		require.NoError(t, service.Forbid(r, w, "", auth.NewProperties()))

		require.Equal(t, verbCaptureHandler{authenticated: true}, *spies["authn"], "authenticate default")
		require.Equal(t, verbCaptureHandler{challenged: true}, *spies["chal"], "challenge default")
		require.Equal(t, verbCaptureHandler{forbidden: true}, *spies["forb"], "forbid default")
	})

	t.Run("no default stays a no-op", func(t *testing.T) {
		t.Parallel()

		schemes := NewSchemeProvider(auth.NewOptions())
		require.NoError(t, schemes.AddScheme(auth.NewScheme("other", "handler")))
		spy := &verbCaptureHandler{}
		provider := newKeyedProvider()
		provider.factories["other"] = func() auth.Handler { return spy }
		service := NewService(schemes, NewHandlerProvider(schemes, provider))

		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()

		result, err := service.Authenticate(r, w, "")
		require.NoError(t, err)
		require.NotNil(t, result)
		require.True(t, result.None, "authenticate without a default yields no result")
		require.NoError(t, service.Challenge(r, w, "", auth.NewProperties()))
		require.NoError(t, service.Forbid(r, w, "", auth.NewProperties()))
		require.Equal(t, verbCaptureHandler{}, *spy, "no handler may be invoked")
	})
}

// allVerbsHandler records every invoked operation by name.
type allVerbsHandler struct {
	plainHandler
	calls []string
}

func (h *allVerbsHandler) record(verb string) error {
	h.calls = append(h.calls, verb)
	return nil
}
func (h *allVerbsHandler) Challenge(*auth.Properties) error { return h.record("challenge") }
func (h *allVerbsHandler) Forbid(*auth.Properties) error    { return h.record("forbid") }
func (h *allVerbsHandler) SignIn(*claims.ClaimsPrincipal, *auth.Properties) error {
	return h.record("sign-in")
}
func (h *allVerbsHandler) SignOut(*auth.Properties) error { return h.record("sign-out") }

// TestServiceUnregisteredDefaultScheme verifies that an operation with an empty
// scheme fails when its default is configured but not registered, and that the
// other unresolved cases stay a no-op.
func TestServiceUnregisteredDefaultScheme(t *testing.T) {
	t.Parallel()

	verbs := map[string]func(*Service, string) error{
		"challenge": func(s *Service, scheme string) error {
			return s.Challenge(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), scheme, nil)
		},
		"forbid": func(s *Service, scheme string) error {
			return s.Forbid(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), scheme, nil)
		},
		"sign-in": func(s *Service, scheme string) error {
			return s.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), scheme, claims.NewClaimsPrincipal(), nil)
		},
		"sign-out": func(s *Service, scheme string) error {
			return s.SignOut(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), scheme, nil)
		},
	}
	all := []string{"challenge", "forbid", "sign-in", "sign-out"}
	dedicated := func(name string) auth.Options {
		return auth.Options{
			DefaultChallengeScheme: name + "-challenge",
			DefaultForbidScheme:    name + "-forbid",
			DefaultSignInScheme:    name + "-sign-in",
			DefaultSignOutScheme:   name + "-sign-out",
		}
	}
	everyVerb := func(name string) map[string]string {
		want := map[string]string{}
		for _, verb := range all {
			want[verb] = name
		}
		return want
	}
	withDefault := func(options auth.Options, name string) auth.Options {
		options.DefaultScheme = name
		return options
	}

	cases := map[string]struct {
		options auth.Options
		scheme  string
		custom  bool
		// wantErr maps a verb to the scheme name its error must carry.
		wantErr map[string]string
		// wantCalled lists the verbs that must reach the handler.
		wantCalled []string
	}{
		"dedicated defaults": {
			options: dedicated("nope"),
			wantErr: map[string]string{
				"challenge": "nope-challenge", "forbid": "nope-forbid",
				"sign-in": "nope-sign-in", "sign-out": "nope-sign-out",
			},
		},
		"dedicated defaults win over a registered DefaultScheme": {
			options: withDefault(dedicated("nope"), "known"),
			wantErr: map[string]string{
				"challenge": "nope-challenge", "forbid": "nope-forbid",
				"sign-in": "nope-sign-in", "sign-out": "nope-sign-out",
			},
		},
		"only DefaultScheme": {options: auth.Options{DefaultScheme: "nope"}, wantErr: everyVerb("nope")},
		"forbid falls back to challenge": {
			options: auth.Options{DefaultChallengeScheme: "nope"},
			wantErr: map[string]string{"challenge": "nope", "forbid": "nope"},
		},
		"sign-out falls back to sign-in": {
			options: auth.Options{DefaultSignInScheme: "nope"},
			wantErr: map[string]string{"sign-in": "nope", "sign-out": "nope"},
		},
		"registered dedicated defaults override": {
			options: auth.Options{
				DefaultScheme:          "nope",
				DefaultChallengeScheme: "known", DefaultForbidScheme: "known",
				DefaultSignInScheme: "known", DefaultSignOutScheme: "known",
			},
			wantCalled: all,
		},
		"authenticate default does not count": {options: auth.Options{DefaultAuthenticateScheme: "nope"}},
		"not configured":                      {},
		"explicit unregistered name":          {options: withDefault(dedicated("nope"), "nope"), scheme: "nope"},
		"custom provider":                     {options: withDefault(dedicated("nope"), "nope"), custom: true},
	}
	for name, tc := range cases {
		for _, verb := range all {
			t.Run(name+"/"+verb, func(t *testing.T) {
				t.Parallel()

				options := tc.options
				registry := NewSchemeProvider(&options)
				require.NoError(t, registry.AddScheme(auth.NewScheme("known", "handler")))
				var schemes auth.SchemeProvider = registry
				if tc.custom {
					schemes = plainSchemeProvider{registry}
				}
				spy := &allVerbsHandler{}
				provider := newKeyedProvider()
				provider.factories["known"] = func() auth.Handler { return spy }
				err := verbs[verb](NewService(schemes, NewHandlerProvider(schemes, provider)), tc.scheme)

				if want := tc.wantErr[verb]; want != "" {
					require.ErrorIs(t, err, wicket.InvalidOperationException)
					require.ErrorContains(t, err, `"`+want+`"`)
					require.ErrorContains(t, err, "default "+verb+" scheme")
				} else {
					require.NoError(t, err)
				}
				var wantCalls []string
				for _, called := range tc.wantCalled {
					if called == verb {
						wantCalls = []string{verb}
					}
				}
				require.Equal(t, wantCalls, spy.calls)
			})
		}
	}
}
