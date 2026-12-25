// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

	return driveRemoteAuthFailureCallbackWithLogger(t, slog.New(slog.DiscardHandler), transport, saveTokens, configure...)
}

// driveRemoteAuthFailureCallbackWithLogger is driveRemoteAuthFailureCallback
// with the handler's logger set to logger.
func driveRemoteAuthFailureCallbackWithLogger(t *testing.T, logger *slog.Logger, transport http.RoundTripper, saveTokens bool, configure ...func(*oauthcore.Events[*oauthcore.Options])) (bool, error, *remoteFailureObservation) {
	t.Helper()

	const correlationId = "cid"
	props := auth.NewProperties()
	props.Items[authcore.CorrelationProperty] = correlationId
	props.Items[authcore.RemoteLoginDeadlineProperty] = "4102444800"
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
		logger,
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

// TestOAuthCallbackExpiresIn covers DW-513: a usable expires_in is saved as
// expires_at; any other value only leaves expires_at out with one Warn that
// does not carry the value, and the login continues. expiresIn is the raw JSON
// of the member; the string forms reach the handler verbatim, whereas gjson
// reformats JSON numbers that are not plain integers. It also covers DW-538:
// in the same callback, CreatingTicketContext.ExpiresIn is non-nil exactly when
// expires_at is saved, and equals expires_at minus the handler's clock.
func TestOAuthCallbackExpiresIn(t *testing.T) {
	t.Parallel()

	const (
		now         = "2026-11-23T12:00:00Z"
		hourLater   = "2026-11-23T13:00:00Z"
		warnMessage = "The expires_in value of the token response is not usable; expires_at is not saved."
	)
	clock := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	maxExpiresAt := clock.Add(9223372036 * time.Second).Format(time.RFC3339)

	tests := []struct {
		name          string
		expiresIn     string
		wantExpiresAt string
		wantWarn      bool
	}{
		{name: "integer", expiresIn: `3600`, wantExpiresAt: hourLater},
		{name: "integer string", expiresIn: `"3600"`, wantExpiresAt: hourLater},
		{name: "plus sign string", expiresIn: `"+3600"`, wantExpiresAt: hourLater},
		{name: "leading zero string", expiresIn: `"03600"`, wantExpiresAt: hourLater},
		{name: "padded", expiresIn: `" 3600 "`, wantExpiresAt: hourLater},
		{name: "padded float", expiresIn: `"\t3600.0\n"`, wantExpiresAt: hourLater},
		{name: "float", expiresIn: `3600.0`, wantExpiresAt: hourLater},
		{name: "float string", expiresIn: `"3600.0"`, wantExpiresAt: hourLater},
		{name: "exponent", expiresIn: `3.6e3`, wantExpiresAt: hourLater},
		{name: "exponent string", expiresIn: `"3.6e3"`, wantExpiresAt: hourLater},
		{name: "upper case plus exponent", expiresIn: `"36E+2"`, wantExpiresAt: hourLater},
		{name: "negative exponent", expiresIn: `"36000e-1"`, wantExpiresAt: hourLater},
		{name: "fraction below one", expiresIn: `"0.36e4"`, wantExpiresAt: hourLater},
		{name: "zero", expiresIn: `0`, wantExpiresAt: now},
		{name: "zero float", expiresIn: `"0.0"`, wantExpiresAt: now},
		{name: "negative zero", expiresIn: `"-0"`, wantExpiresAt: now},
		{name: "negative zero float", expiresIn: `"-0.0"`, wantExpiresAt: now},
		{name: "zero huge exponent", expiresIn: `"0e99999999999999999999"`, wantExpiresAt: now},
		{name: "max", expiresIn: `9223372036`, wantExpiresAt: maxExpiresAt},
		{name: "max float", expiresIn: `"9223372036.0"`, wantExpiresAt: maxExpiresAt},

		{name: "missing"},
		{name: "null", expiresIn: `null`},
		{name: "empty", expiresIn: `""`},
		{name: "blank", expiresIn: `"  "`},

		{name: "negative", expiresIn: `-1`, wantWarn: true},
		{name: "negative float", expiresIn: `"-3600.0"`, wantWarn: true},
		{name: "above max", expiresIn: `9223372037`, wantWarn: true},
		{name: "above max float", expiresIn: `"9223372037.0"`, wantWarn: true},
		{name: "above int64", expiresIn: `99999999999999999999`, wantWarn: true},
		{name: "float overflow", expiresIn: `1e400`, wantWarn: true},
		{name: "float overflow string", expiresIn: `"1e400"`, wantWarn: true},
		{name: "exponent max int", expiresIn: `"1.0e9223372036854775807"`, wantWarn: true},
		{name: "exponent min int", expiresIn: `"1.5e-9223372036854775808"`, wantWarn: true},
		{name: "exponent above int", expiresIn: `"1e99999999999999999999"`, wantWarn: true},
		{name: "non-integral", expiresIn: `3600.5`, wantWarn: true},
		{name: "non-integral beyond float64 precision", expiresIn: `"3600.00000000000000000001"`, wantWarn: true},
		{name: "non-integral underflow", expiresIn: `"1e-400"`, wantWarn: true},
		{name: "text", expiresIn: `"abc"`, wantWarn: true},
		{name: "NaN", expiresIn: `"NaN"`, wantWarn: true},
		{name: "Inf", expiresIn: `"Inf"`, wantWarn: true},
		{name: "hex", expiresIn: `"0x10"`, wantWarn: true},
		{name: "hex float", expiresIn: `"0x1p4"`, wantWarn: true},
		{name: "underscore", expiresIn: `"3_600"`, wantWarn: true},
		{name: "true", expiresIn: `true`, wantWarn: true},
		{name: "inner space", expiresIn: `"36 00"`, wantWarn: true},
		{name: "bare fraction", expiresIn: `"3600."`, wantWarn: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := `{"access_token":"at","refresh_token":"rt","token_type":"Bearer"`
			if tc.expiresIn != "" {
				body += `,"expires_in":` + tc.expiresIn
			}
			body += `}`
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

			var creatingTicketCalls int
			var lifetime *time.Duration
			observeExpiresIn := func(events *oauthcore.Events[*oauthcore.Options]) {
				events.OnCreatingTicket = func(ctx *oauthcore.CreatingTicketContext[*oauthcore.Options]) error {
					creatingTicketCalls++
					lifetime = ctx.ExpiresIn()
					return nil
				}
			}

			handled, err, obs := driveRemoteAuthFailureCallbackWithLogger(t, logger, tokenEndpointTransport(body), true, observeExpiresIn)

			require.NoError(t, err)
			assert.True(t, handled)
			assert.Zero(t, obs.remoteFailureCalls, "OnRemoteFailure must not fire")
			require.Equal(t, 1, obs.ticketReceivedCalls, "OnTicketReceived must be invoked once")
			require.Equal(t, 1, creatingTicketCalls, "OnCreatingTicket must be invoked once")
			require.NotNil(t, obs.ticketProperties)
			items := obs.ticketProperties.Items
			assert.Equal(t, "at", items[auth.TokenKeyPrefix+"access_token"])
			assert.Equal(t, "rt", items[auth.TokenKeyPrefix+"refresh_token"])
			assert.Equal(t, "Bearer", items[auth.TokenKeyPrefix+"token_type"])

			wantNames := "access_token;refresh_token;token_type"
			if tc.wantExpiresAt != "" {
				wantNames += ";expires_at"
				assert.Equal(t, tc.wantExpiresAt, items[auth.TokenKeyPrefix+"expires_at"])
			} else {
				assert.NotContains(t, items, auth.TokenKeyPrefix+"expires_at")
			}
			assert.Equal(t, wantNames, items[auth.TokenNamesKey])

			if expiresAt, saved := items[auth.TokenKeyPrefix+"expires_at"]; saved {
				if assert.NotNil(t, lifetime, "ExpiresIn must be non-nil when expires_at is saved") {
					assert.Equal(t, expiresAt, clock.Add(*lifetime).Format(time.RFC3339))
				}
			} else {
				assert.Nil(t, lifetime, "ExpiresIn must be nil when expires_at is not saved")
			}

			if !tc.wantWarn {
				assert.Empty(t, logs.String(), "nothing must be logged at Warn or above")
				return
			}
			// A second record would make the whole output invalid JSON.
			var record map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &record), "exactly one Warn record is expected, got %q", logs.String())
			delete(record, slog.TimeKey)
			assert.Equal(t, map[string]any{slog.LevelKey: "WARN", slog.MessageKey: warnMessage}, record, "only the fixed message may be logged")
		})
	}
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
