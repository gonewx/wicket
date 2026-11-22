// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// stubAuthOptions is an optspkg.Options[*auth.Options] test double returning a
// fixed value or error, standing in for the per-request options manager.
type stubAuthOptions struct {
	value *auth.Options
	err   error
}

func (s stubAuthOptions) Value() (*auth.Options, error) { return s.value, s.err }

// noopSignInService is an auth.Service test double whose SignIn succeeds
// without writing, so the callback redirect is the only response written.
type noopSignInService struct{}

func (noopSignInService) Authenticate(*http.Request, http.ResponseWriter, string) (*auth.Result, error) {
	return auth.NoResult(), nil
}
func (noopSignInService) Challenge(*http.Request, http.ResponseWriter, string, *auth.Properties) error {
	return nil
}
func (noopSignInService) Forbid(*http.Request, http.ResponseWriter, string, *auth.Properties) error {
	return nil
}
func (noopSignInService) SignIn(*http.Request, http.ResponseWriter, string, *claims.ClaimsPrincipal, *auth.Properties) error {
	return nil
}
func (noopSignInService) SignOut(*http.Request, http.ResponseWriter, string, *auth.Properties) error {
	return nil
}

// successOverride is an auth.RemoteHandlerOverride whose remote authenticate
// step yields a successful ticket carrying the given return URI.
type successOverride struct {
	returnUri string
}

func (o successOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	props := auth.NewProperties()
	uri := o.returnUri
	props.SetRedirectUri(&uri)
	return auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", props)), nil
}

func (successOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// scopeWithSeeOther builds a request scope exposing auth.Options with the
// given UseSeeOtherRedirects value and a no-op auth.Service.
func scopeWithSeeOther(seeOther bool) *keyedProvider {
	provider := newKeyedProvider()
	opts := auth.NewOptions()
	opts.UseSeeOtherRedirects = seeOther
	provider.services[reflect.TypeFor[optspkg.Options[*auth.Options]]()] = optspkg.Options[*auth.Options](stubAuthOptions{value: opts})
	provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(noopSignInService{})
	return provider
}

// newRedirectTestHandler assembles a RemoteHandler white-box for driving the
// callback-success and access-denied redirects directly.
func newRedirectTestHandler(req *http.Request, w http.ResponseWriter, override auth.RemoteHandlerOverride) *RemoteHandler[*RemoteOptions] {
	opts := NewRemoteOptions()
	opts.SetCallbackPath("/signin-ext")
	opts.SetSignInScheme("cookies")
	opts.SetAccessDeniedPath("/account/denied")
	h := &RemoteHandler[*RemoteOptions]{remoteOverride: override}
	h.Handler = &Handler[*RemoteOptions]{
		Options: opts,
		Events:  NewRemoteEvents[*RemoteOptions](),
		Scheme:  auth.NewScheme("ext", "handler"),
		Clock:   common.NewMockSystemClock(),
		Logger:  common.NewTestLogger(),
	}
	h.request = req
	h.response = w
	return h
}

// TestExternalRedirectStatusCodeFallbacks covers the helper's resolution
// matrix: only an explicitly enabled auth.Options yields 303; every missing
// or failing link in the chain falls back silently to 302.
func TestExternalRedirectStatusCodeFallbacks(t *testing.T) {
	t.Parallel()

	withOptions := func(opts optspkg.Options[*auth.Options]) context.Context {
		provider := newKeyedProvider()
		if opts != nil {
			provider.services[reflect.TypeFor[optspkg.Options[*auth.Options]]()] = opts
		}
		return hosting.ContextWithScope(context.Background(), provider)
	}
	enabled := auth.NewOptions()
	enabled.UseSeeOtherRedirects = true

	cases := map[string]struct {
		ctx  context.Context
		want int
	}{
		"nil context":            {ctx: nil, want: http.StatusFound},
		"no request scope":       {ctx: context.Background(), want: http.StatusFound},
		"options not registered": {ctx: withOptions(nil), want: http.StatusFound},
		"options value error": {
			ctx:  withOptions(stubAuthOptions{err: errors.New("configure failed")}),
			want: http.StatusFound,
		},
		"options value nil":     {ctx: withOptions(stubAuthOptions{}), want: http.StatusFound},
		"switch off by default": {ctx: withOptions(stubAuthOptions{value: auth.NewOptions()}), want: http.StatusFound},
		"switch on":             {ctx: withOptions(stubAuthOptions{value: enabled}), want: http.StatusSeeOther},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, ExternalRedirectStatusCode(tc.ctx))
		})
	}
}

var seeOtherStates = map[string]struct {
	seeOther bool
	want     int
}{
	"switch off": {seeOther: false, want: http.StatusFound},
	"switch on":  {seeOther: true, want: http.StatusSeeOther},
}

// TestMiddlewareFailureRedirectStatus covers the middleware failure redirect:
// the status follows the switch while the Location stays the same.
func TestMiddlewareFailureRedirectStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range seeOtherStates {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
			provider := scopeWithSeeOther(tc.seeOther)
			spy := &requestHandlerSpy{should: true, handleErr: errors.New("token exchange failed")}
			provider.factories["ext"] = func() auth.Handler { return spy }
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

			request := httptest.NewRequest(http.MethodPost, "/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			response := httptest.NewRecorder()
			downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("downstream must not be reached")
			})

			Middleware(schemes, nil, "/account/login-failed")(downstream).ServeHTTP(response, request)

			require.Equal(t, tc.want, response.Code)
			require.Equal(t, "/account/login-failed?error="+auth.ExternalLoginFailedError, response.Header().Get("Location"))
		})
	}
}

// TestRemoteHandlerCallbackRedirectStatus covers the successful callback
// redirect to the ticket's return URI.
func TestRemoteHandlerCallbackRedirectStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range seeOtherStates {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodPost, "http://example.com/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), scopeWithSeeOther(tc.seeOther)))
			response := httptest.NewRecorder()
			h := newRedirectTestHandler(request, response, successOverride{returnUri: "/home"})

			handled, err := h.HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)
			require.Equal(t, tc.want, response.Code)
			require.Equal(t, "/home", response.Header().Get("Location"))
		})
	}
}

// TestRemoteHandlerAccessDeniedRedirectStatus covers the access_denied
// redirect to the configured AccessDeniedPath.
func TestRemoteHandlerAccessDeniedRedirectStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range seeOtherStates {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodPost, "http://example.com/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), scopeWithSeeOther(tc.seeOther)))
			response := httptest.NewRecorder()
			h := newRedirectTestHandler(request, response, successOverride{})

			props := auth.NewProperties()
			returnUrl := "/home"
			props.SetRedirectUri(&returnUrl)
			result, err := h.HandleAccessDeniedError(props)
			require.NoError(t, err)
			require.True(t, result.Handled)
			require.Equal(t, tc.want, response.Code)
			require.Equal(t, "http://example.com/account/denied?ReturnUrl=%2Fhome", response.Header().Get("Location"))
		})
	}
}
