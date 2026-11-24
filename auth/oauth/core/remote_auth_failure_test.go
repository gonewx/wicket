// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// tokenEndpointTransport answers every backchannel request with a 200 JSON
// body.
func tokenEndpointTransport(body string) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})
}

// remoteFailureObservation records the events raised during a callback.
type remoteFailureObservation struct {
	ticketReceivedCalls int
	ticketProperties    *auth.Properties
	remoteFailureCalls  int
	failure             error
	properties          *auth.Properties
	response            *httptest.ResponseRecorder
}

// driveRemoteAuthFailureCallback runs a code callback through a real oauth
// Handler whose backchannel uses transport, and returns HandleRequest's
// results with the observed events.
func driveRemoteAuthFailureCallback(t *testing.T, transport http.RoundTripper, saveTokens bool, configure ...func(*oauthcore.Events[*oauthcore.Options])) (bool, error, *remoteFailureObservation) {
	t.Helper()

	const correlationId = "cid"
	props := auth.NewProperties()
	props.Items[authcore.CorrelationProperty] = correlationId
	props.Items["custom-item"] = "custom-value"

	obs := &remoteFailureObservation{}
	events := oauthcore.NewEvents[*oauthcore.Options]()
	events.OnTicketReceived = func(ctx *authevents.TicketReceivedContext[*oauthcore.Options]) error {
		obs.ticketReceivedCalls++
		obs.ticketProperties = ctx.Properties
		// Stop before sign-in: the test only observes the issued ticket.
		ctx.HandleResponse()
		return nil
	}
	events.OnRemoteFailure = func(ctx *authevents.RemoteFailureContext[*oauthcore.Options]) error {
		obs.remoteFailureCalls++
		obs.failure = ctx.Failure
		obs.properties = ctx.Properties
		return nil
	}
	for _, c := range configure {
		c(events)
	}

	opts := oauthcore.NewOptions()
	opts.SetClientId("client-id")
	opts.SetClientSecret("secret")
	opts.SetAuthorizationEndpoint("https://idp.example.com/authorize")
	opts.SetTokenEndpoint("https://idp.example.com/token")
	opts.SetCallbackPath("/signin-oauth")
	opts.SetSignInScheme("cookies")
	opts.SetStateDataFormat(fixedStateFormat{props: props})
	opts.SetEvents(events)
	opts.SetBackchannel(&http.Client{Transport: transport})
	opts.SetSaveTokens(saveTokens)

	h := oauthcore.NewHandler[*oauthcore.Options](
		&staticCoreOptionsMonitor{opts: opts},
		slog.New(slog.DiscardHandler),
		fixedCoreClock{at: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)},
	)
	h.Override(h)

	request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-oauth?code=auth-code&state=state-token", nil)
	response := httptest.NewRecorder()
	require.NoError(t, h.Initialize(request, response, &auth.Scheme{Name: "oauth", HandlerType: "OAuthHandler"}))
	request.AddCookie(&http.Cookie{Name: h.Options.CorrelationCookie().Name() + correlationId, Value: authcore.CorrelationMarker})

	handled, err := h.HandleRequest()
	obs.response = response
	return handled, err, obs
}

// assertRemoteAuthFailure checks that the callback failed through the
// RemoteFailure path with want as the original error.
func assertRemoteAuthFailure(t *testing.T, handled bool, err error, obs *remoteFailureObservation, want error) {
	t.Helper()

	require.Error(t, err)
	assert.False(t, handled)
	assert.True(t, strings.HasPrefix(err.Error(), "An error was encountered while handling the remote login."), "unexpected error %q", err)
	assert.NotContains(t, err.Error(), "Invalid return state")
	assert.False(t, errors.Is(err, wicket.InvalidOperationException), "error %q must not match InvalidOperationException", err)
	assert.ErrorIs(t, err, want)

	assert.Zero(t, obs.ticketReceivedCalls, "OnTicketReceived must not fire")
	require.Equal(t, 1, obs.remoteFailureCalls, "OnRemoteFailure must be invoked once")
	require.Error(t, obs.failure)
	assert.ErrorIs(t, obs.failure, want)
	assert.NotContains(t, obs.failure.Error(), "Invalid return state")
	assert.False(t, errors.Is(obs.failure, wicket.InvalidOperationException))

	require.NotNil(t, obs.properties, "RemoteFailureContext.Properties must carry the callback properties")
	assert.Equal(t, "custom-value", obs.properties.Items["custom-item"])
}

func TestOAuthCallbackExchangeCodeErrorRoutesToRemoteFailure(t *testing.T) {
	t.Parallel()

	errTransport := errors.New("backchannel transport failed")
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errTransport })

	handled, err, obs := driveRemoteAuthFailureCallback(t, transport, false)

	assertRemoteAuthFailure(t, handled, err, obs, errTransport)
}

func TestOAuthCallbackInvalidExpiresInRoutesToRemoteFailure(t *testing.T) {
	t.Parallel()

	transport := tokenEndpointTransport(`{"access_token":"at","expires_in":"abc"}`)

	handled, err, obs := driveRemoteAuthFailureCallback(t, transport, true)

	assertRemoteAuthFailure(t, handled, err, obs, strconv.ErrSyntax)
}

// TestOAuthCallbackStoreTokensErrorRoutesToRemoteFailure replaces the
// package token storage function, so it must not run in parallel.
func TestOAuthCallbackStoreTokensErrorRoutesToRemoteFailure(t *testing.T) {
	errStore := errors.New("store tokens failed")
	var storeCalls int
	oauthcore.SetStoreTokensForTest(t, func(*auth.Properties, []*auth.Token) error {
		storeCalls++
		return errStore
	})
	transport := tokenEndpointTransport(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`)

	handled, err, obs := driveRemoteAuthFailureCallback(t, transport, true)

	assert.Equal(t, 1, storeCalls)
	assertRemoteAuthFailure(t, handled, err, obs, errStore)
}

// TestOAuthCallbackSaveTokensSucceeds checks that a valid callback with
// SaveTokens set still issues the ticket with the stored tokens.
func TestOAuthCallbackSaveTokensSucceeds(t *testing.T) {
	t.Parallel()

	transport := tokenEndpointTransport(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`)

	handled, err, obs := driveRemoteAuthFailureCallback(t, transport, true)

	require.NoError(t, err)
	assert.True(t, handled)
	assert.Zero(t, obs.remoteFailureCalls, "OnRemoteFailure must not fire")
	require.Equal(t, 1, obs.ticketReceivedCalls, "OnTicketReceived must be invoked once")
	require.NotNil(t, obs.ticketProperties)
	assert.Equal(t, "at", obs.ticketProperties.Items[auth.TokenKeyPrefix+"access_token"])
	assert.Equal(t, "Bearer", obs.ticketProperties.Items[auth.TokenKeyPrefix+"token_type"])
	assert.Equal(t, "2026-11-23T13:00:00Z", obs.ticketProperties.Items[auth.TokenKeyPrefix+"expires_at"])
	assert.Equal(t, "access_token;token_type;expires_at", obs.ticketProperties.Items[auth.TokenNamesKey])
}

// TestOAuthCallbackCreatingTicketWritesThenFails covers DW-478 on the real
// oauth path: a CreatingTicket event that writes a response through its
// context and then fails makes HandleRemoteAuthenticate return a failed
// result. The RemoteFailure event still runs, but the leg is reported handled,
// so the authentication middleware writes nothing over the event's response.
func TestOAuthCallbackCreatingTicketWritesThenFails(t *testing.T) {
	t.Parallel()

	transport := tokenEndpointTransport(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`)
	errCreating := errors.New("creating ticket rejected")

	handled, err, obs := driveRemoteAuthFailureCallback(t, transport, false, func(events *oauthcore.Events[*oauthcore.Options]) {
		events.OnCreatingTicket = func(ctx *oauthcore.CreatingTicketContext[*oauthcore.Options]) error {
			http.Error(ctx.Response, "account blocked", http.StatusForbidden)
			return errCreating
		}
	})

	assert.True(t, handled, "a committed response must be reported handled")
	require.ErrorIs(t, err, errCreating)
	assert.Equal(t, 1, obs.remoteFailureCalls, "OnRemoteFailure must still run")
	assert.Zero(t, obs.ticketReceivedCalls, "OnTicketReceived must not fire")
	assert.Equal(t, http.StatusForbidden, obs.response.Code)
	assert.Equal(t, "account blocked\n", obs.response.Body.String())
}
