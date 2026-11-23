// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/require"
)

// fixedStateFormat is a SecureDataFormat test double: every state value
// unprotects to the same properties, and Protect returns a fixed token.
type fixedStateFormat struct {
	props *auth.Properties
}

func (f fixedStateFormat) Protect(*auth.Properties) string                      { return "state-token" }
func (f fixedStateFormat) ProtectWithPurpose(*auth.Properties, string) string   { return "state-token" }
func (f fixedStateFormat) Unprotect(string) *auth.Properties                    { return f.props }
func (f fixedStateFormat) UnprotectWithPurpose(string, string) *auth.Properties { return f.props }

// newEventErrorsOAuthHandler builds and initializes a real oauth Handler on
// request with the given events.
func newEventErrorsOAuthHandler(t *testing.T, events *oauthcore.Events[*oauthcore.Options], props *auth.Properties, request *http.Request, response http.ResponseWriter) *oauthcore.Handler[*oauthcore.Options] {
	t.Helper()

	opts := oauthcore.NewOptions()
	opts.SetClientId("client-id")
	opts.SetClientSecret("secret")
	opts.SetAuthorizationEndpoint("https://idp.example.com/authorize")
	opts.SetTokenEndpoint("https://idp.example.com/token")
	opts.SetCallbackPath("/signin-oauth")
	opts.SetSignInScheme("cookies")
	opts.SetStateDataFormat(fixedStateFormat{props: props})
	opts.SetEvents(events)

	h := oauthcore.NewHandler[*oauthcore.Options](
		&staticCoreOptionsMonitor{opts: opts},
		slog.New(slog.DiscardHandler),
		fixedCoreClock{at: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)},
	)
	h.Override(h)
	require.NoError(t, h.Initialize(request, response, &auth.Scheme{Name: "oauth", HandlerType: "OAuthHandler"}))
	return h
}

// TestOAuthAccessDeniedEventError drives an access_denied callback through a
// real oauth Handler: an AccessDenied event error fails the leg with
// HandleRequest returning (false, err) matching the event's error, and the
// RemoteFailure event is not raised even when it would skip.
func TestOAuthAccessDeniedEventError(t *testing.T) {
	t.Parallel()

	errEvent := errors.New("access denied event failed")
	props := auth.NewProperties()
	props.Items[authcore.CorrelationProperty] = "cid"

	var remoteFailureCalls atomic.Int32
	events := oauthcore.NewEvents[*oauthcore.Options]()
	events.OnAccessDenied = func(*authevents.AccessDeniedContext[*oauthcore.Options]) error {
		return errEvent
	}
	events.OnRemoteFailure = func(ctx *authevents.RemoteFailureContext[*oauthcore.Options]) error {
		remoteFailureCalls.Add(1)
		ctx.SkipHandler()
		return nil
	}

	request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-oauth?error=access_denied&state=state-token", nil)
	response := httptest.NewRecorder()
	h := newEventErrorsOAuthHandler(t, events, props, request, response)
	request.AddCookie(&http.Cookie{Name: h.Options.CorrelationCookie().Name() + "cid", Value: authcore.CorrelationMarker})

	handled, err := h.HandleRequest()

	require.False(t, handled, "handled")
	require.ErrorIs(t, err, errEvent)
	require.Contains(t, err.Error(), "An error was returned from the AccessDenied event")
	require.NotContains(t, err.Error(), "Invalid return state")
	require.Zero(t, remoteFailureCalls.Load(), "RemoteFailure must not be raised")
	require.Empty(t, response.Header().Get("Location"), "no redirect is written")
}

// TestOAuthRedirectToAuthorizationEndpointEventError verifies that a
// RedirectToAuthorizationEndpoint event error is returned by Challenge, and
// that the default event still redirects without error.
func TestOAuthRedirectToAuthorizationEndpointEventError(t *testing.T) {
	t.Parallel()

	errEvent := errors.New("redirect event failed")
	cases := map[string]struct {
		onRedirect func(*authevents.RedirectContext[*oauthcore.Options]) error // nil => default event
		wantErr    error
	}{
		"default event redirects": {},
		"event error is returned": {
			onRedirect: func(*authevents.RedirectContext[*oauthcore.Options]) error { return errEvent },
			wantErr:    errEvent,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			events := oauthcore.NewEvents[*oauthcore.Options]()
			if tc.onRedirect != nil {
				events.OnRedirectToAuthorizationEndpoint = tc.onRedirect
			}
			request := httptest.NewRequest(http.MethodGet, "http://example.com/login", nil)
			response := httptest.NewRecorder()
			h := newEventErrorsOAuthHandler(t, events, auth.NewProperties(), request, response)

			err := h.Challenge(auth.NewProperties())

			if tc.wantErr == nil {
				require.NoError(t, err)
				require.Equal(t, http.StatusFound, response.Code)
				require.Contains(t, response.Header().Get("Location"), "https://idp.example.com/authorize?")
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
			require.Contains(t, err.Error(), "An error was returned from the RedirectToAuthorizationEndpoint event")
		})
	}
}
