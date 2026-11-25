// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"io"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// signInCall is the identity one SignIn call received.
type signInCall struct {
	principal  *claims.ClaimsPrincipal
	properties *auth.Properties
	// left is, for an issued identity, the properties the TicketReceived event
	// left in its context; for a stored one, the instance SignIn received.
	left *auth.Properties
}

// signInRecorder is an auth.Service test double recording SignIn calls; SignIn
// writes nothing, so the callback redirect stays the only default response.
type signInRecorder struct {
	noopSignInService
	mu    sync.Mutex
	calls []signInCall
}

func (s *signInRecorder) SignIn(_ *http.Request, _ http.ResponseWriter, _ string, principal *claims.ClaimsPrincipal, properties *auth.Properties) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, signInCall{principal: principal, properties: properties})
	return nil
}

func (s *signInRecorder) recorded() []signInCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// ticketRecorder wraps an auth.RemoteHandlerOverride and records the identity
// of the ticket its remote authenticate step yields, before any event runs.
type ticketRecorder struct {
	auth.RemoteHandlerOverride
	issued *atomic.Pointer[signInCall]
}

func (o ticketRecorder) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	result, err := o.RemoteHandlerOverride.HandleRemoteAuthenticate()
	if result != nil && result.Result != nil && result.Ticket != nil {
		o.issued.Store(&signInCall{principal: result.Ticket.Principal, properties: result.Ticket.Properties})
	}
	return result, err
}

// accessDeniedOverride mirrors the oauth handler's access_denied branch: it
// raises the AccessDenied event through HandleAccessDeniedError and passes its
// error through unchanged, falling back to a failure when the event leaves no
// result.
type accessDeniedOverride struct {
	h *RemoteHandler[*RemoteOptions]
}

// errAccessDenied is the remote failure accessDeniedOverride reports when the
// AccessDenied event leaves no result.
var errAccessDenied = errors.New("access was denied")

func (o accessDeniedOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	props := auth.NewProperties()
	returnUrl := "/home"
	props.SetRedirectUri(&returnUrl)
	result, err := o.h.HandleAccessDeniedError(props)
	if err != nil {
		return nil, err
	}
	if result.Result == nil || !result.None {
		return result, nil
	}
	return auth.HandleRequestFail(errAccessDenied, props), nil
}

func (accessDeniedOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// nilPrincipalOverride is an auth.RemoteHandlerOverride whose remote
// authenticate step succeeds with a ticket carrying a nil principal.
type nilPrincipalOverride struct{}

func (nilPrincipalOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	props := auth.NewProperties()
	returnUrl := "/home"
	props.SetRedirectUri(&returnUrl)
	return auth.HandleRequestSuccess(auth.NewTicket(nil, "ext", props)), nil
}

func (nilPrincipalOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// nilItemsOverride is an auth.RemoteHandlerOverride whose remote authenticate
// step succeeds with a ticket whose properties have nil Items.
type nilItemsOverride struct{}

func (nilItemsOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	return auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", &auth.Properties{})), nil
}

func (nilItemsOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// nilPropertiesOverride is an auth.RemoteHandlerOverride whose remote
// authenticate step succeeds with a ticket literal whose Properties are nil.
type nilPropertiesOverride struct{}

func (nilPropertiesOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	return auth.HandleRequestSuccess(&auth.Ticket{Scheme: "ext", Principal: claims.NewClaimsPrincipal()}), nil
}

func (nilPropertiesOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// eventErrorsHandler is the remote handler under test, with a white-box
// Initialize so the middleware drives the real HandleRequest.
type eventErrorsHandler struct {
	*RemoteHandler[*RemoteOptions]
}

func (h *eventErrorsHandler) Initialize(r *http.Request, w http.ResponseWriter, scheme *auth.Scheme) error {
	h.request = r
	h.response = w
	h.Scheme = scheme
	return nil
}

// eventErrorsCase describes one row of the remote event error matrix.
type eventErrorsCase struct {
	accessDenied     bool // drive the access_denied branch instead of a successful ticket
	nilPrincipal     bool // the remote step's successful ticket carries a nil principal
	nilItems         bool // the remote step's successful ticket carries properties with nil Items
	nilProperties    bool // the remote step's successful ticket carries nil properties
	accessDeniedPath string
	failurePath      string // the middleware's external failure path
	onRemoteFailure  func(*authevents.RemoteFailureContext[*RemoteOptions]) error
	onTicketReceived func(*authevents.TicketReceivedContext[*RemoteOptions]) error
	onAccessDenied   func(*authevents.AccessDeniedContext[*RemoteOptions]) error

	wantHandled      bool
	wantErrIs        error  // nil => HandleRequest returns no error
	wantErrIsNot     error  // an error the returned error must not match; nil => not checked
	wantOriginalErr  bool   // the error also carries the original remote failure ("access was denied")
	wantErrText      string // substring of the returned error
	wantInvalidState bool   // the error is the "Invalid return state" failure; false => it must not be
	wantStatus       int
	wantLocation     string // empty => no Location header
	wantBody         string // exact client body; empty => not checked
	wantNext         bool   // the downstream handler runs (and answers 202)
	wantSignIns      int32
	wantPrincipal    *claims.ClaimsPrincipal // the instance signed in; nil => the remote step's
	wantReplaced     bool                    // signs in with the instance the event left, not the remote step's
	wantFailureCalls int32
	wantWarn         string // substring of a handler WARN line; empty => none from the handler
	wantWarnFailure  error  // error carried by that line's failure attribute; nil => no attribute
}

// requireSignIns asserts the number of recorded SignIn calls and, by pointer,
// the identity each received; issued is the identity the remote step yielded.
func (tc eventErrorsCase) requireSignIns(t *testing.T, recorder *signInRecorder, issued *signInCall) {
	t.Helper()
	calls := recorder.recorded()
	require.Len(t, calls, int(tc.wantSignIns), "SignIn calls")
	if len(calls) == 0 {
		return
	}
	require.NotNil(t, issued, "the remote step yields a ticket")
	wantPrincipal, wantProperties := tc.wantPrincipal, issued.properties
	if wantPrincipal == nil {
		wantPrincipal = issued.principal
	}
	if tc.wantReplaced {
		wantProperties = issued.left
		require.NotSame(t, issued.properties, wantProperties, "the event replaces the properties")
	}
	require.NotNil(t, wantPrincipal, "a case that signs in expects a principal")
	for _, call := range calls {
		require.Same(t, wantPrincipal, call.principal, "SignIn principal")
		require.Same(t, wantProperties, call.properties, "SignIn properties")
		require.Equal(t, "ext", call.properties.Items[AuthSchemeKey], "SignIn properties marker")
	}
}

// buildEventErrorsHandler assembles the handler of a case, counting
// RemoteFailure invocations, recording the remote step's ticket identity and
// the properties the TicketReceived event left in issued and logging to logger.
func buildEventErrorsHandler(tc eventErrorsCase, logger *slog.Logger, failureCalls *atomic.Int32, issued *atomic.Pointer[signInCall]) *RemoteHandler[*RemoteOptions] {
	opts := NewRemoteOptions()
	opts.SetCallbackPath("/signin-ext")
	opts.SetSignInScheme("cookies")
	opts.SetAccessDeniedPath(tc.accessDeniedPath)
	h := &RemoteHandler[*RemoteOptions]{}
	h.Handler = &Handler[*RemoteOptions]{
		Options: opts,
		Scheme:  auth.NewScheme("ext", "handler"),
		Clock:   common.NewMockSystemClock(),
		Logger:  logger,
	}
	if tc.accessDenied {
		h.remoteOverride = accessDeniedOverride{h: h}
	} else if tc.nilPrincipal {
		h.remoteOverride = nilPrincipalOverride{}
	} else if tc.nilItems {
		h.remoteOverride = nilItemsOverride{}
	} else if tc.nilProperties {
		h.remoteOverride = nilPropertiesOverride{}
	} else {
		h.remoteOverride = successOverride{returnUri: "/home"}
	}
	h.remoteOverride = ticketRecorder{RemoteHandlerOverride: h.remoteOverride, issued: issued}
	onTicketReceived := tc.onTicketReceived
	if onTicketReceived != nil {
		onTicketReceived = func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
			err := tc.onTicketReceived(ctx)
			if call := issued.Load(); call != nil {
				issued.Store(&signInCall{principal: call.principal, properties: call.properties, left: ctx.Properties})
			}
			return err
		}
	}
	h.Handler.Events = &RemoteEvents[*RemoteOptions]{
		OnRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
			failureCalls.Add(1)
			if tc.onRemoteFailure != nil {
				return tc.onRemoteFailure(ctx)
			}
			return nil
		},
		OnTicketReceived: onTicketReceived,
		OnAccessDenied:   tc.onAccessDenied,
	}
	return h
}

// eventScope builds a request scope exposing auth.Options (302 redirects) and
// recorder as the auth.Service.
func eventScope(recorder *signInRecorder) *keyedProvider {
	provider := newKeyedProvider()
	provider.services[reflect.TypeFor[optspkg.Options[*auth.Options]]()] = optspkg.Options[*auth.Options](stubAuthOptions{value: auth.NewOptions()})
	provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(recorder)
	return provider
}

func customRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/custom", http.StatusFound)
}

// setTicketResult returns a TicketReceived event that only sets the result.
func setTicketResult(result *auth.HandleRequestResult) func(*authevents.TicketReceivedContext[*RemoteOptions]) error {
	return func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
		ctx.Result = result
		return nil
	}
}

// TestRemoteEventErrors covers the remote event error matrix. Each row is
// driven twice: through a real server and the authentication middleware, to
// assert what the client receives (status, Location, a single WriteHeader,
// downstream reached only when expected), and by calling HandleRequest
// directly, to assert the (handled, error) contract.
func TestRemoteEventErrors(t *testing.T) {
	t.Parallel()

	errEvent := errors.New("host event failed")
	const errTextNilPrincipal = "No principal is available to sign in after the TicketReceived event. "
	const errTextNilProperties = "No properties are available to sign in with after the TicketReceived event. "
	// Compared by pointer only: the handler under test must not mutate it, as
	// the rows run in parallel. Properties are marked by the handler, so each
	// event run builds its own.
	newPrincipal := claims.NewClaimsPrincipal()
	otherTicketResult := func() *auth.HandleRequestResult {
		return auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", auth.NewProperties()))
	}
	cases := map[string]eventErrorsCase{
		"default events sign in and redirect": {
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
		},
		"RemoteFailure error without a response": {
			accessDenied:    true,
			onRemoteFailure: func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return errEvent },
			wantHandled:     false, wantErrIs: errEvent, wantOriginalErr: true, wantErrText: "An error was returned from the RemoteFailure event",
			wantStatus: http.StatusInternalServerError, wantFailureCalls: 1,
		},
		"RemoteFailure error that skipped without a response": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.SkipHandler()
				return errEvent
			},
			wantHandled: false, wantErrIs: errEvent, wantOriginalErr: true,
			wantStatus: http.StatusInternalServerError, wantFailureCalls: 1,
		},
		"RemoteFailure error after a response": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return errEvent
			},
			wantHandled: true, wantErrIs: errEvent, wantOriginalErr: true,
			wantStatus: http.StatusFound, wantLocation: "/custom", wantFailureCalls: 1,
		},
		"TicketReceived error without a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.HandleResponse()
				return errEvent
			},
			wantHandled: false, wantErrIs: errEvent, wantErrText: "An error was returned from the TicketReceived event",
			wantStatus: http.StatusInternalServerError,
		},
		"TicketReceived error after a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return errEvent
			},
			wantHandled: true, wantErrIs: errEvent,
			wantStatus: http.StatusFound, wantLocation: "/custom",
		},
		"TicketReceived response without Handled": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/custom",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived response with Skipped": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				ctx.SkipHandler()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/custom",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived failure without a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Fail(errEvent)
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived failure without a response and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Fail(errEvent)
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil failure without a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Fail(nil)
				return nil
			},
			wantHandled: false, wantErrIs: authevents.ErrFailWithoutError, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil failure without a response and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Fail(nil)
				return nil
			},
			wantHandled: false, wantErrIs: authevents.ErrFailWithoutError, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived response with Handled": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.HandleResponse()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
		},
		"TicketReceived skipped without a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.SkipHandler()
				return nil
			},
			wantHandled: false, wantStatus: http.StatusAccepted, wantNext: true,
		},
		"TicketReceived without a result signs in and redirects": {
			onTicketReceived: func(*authevents.TicketReceivedContext[*RemoteOptions]) error { return nil },
			wantHandled:      true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
		},
		"TicketReceived success result signs in and redirects": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Success()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
		},
		"TicketReceived response with Fail": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Fail(errEvent)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn:        "The TicketReceived event wrote a response without marking the result Handled",
			wantWarnFailure: errEvent,
		},
		"TicketReceived response with a nil Fail": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Fail(nil)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn:        "The TicketReceived event wrote a response without marking the result Handled",
			wantWarnFailure: authevents.ErrFailWithoutError,
		},
		"TicketReceived nil failure result without a response": {
			onTicketReceived: setTicketResult(auth.HandleRequestFail(nil, nil)),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil failure result without a response and an ExternalFailurePath": {
			failurePath:      "/account/external-failure",
			onTicketReceived: setTicketResult(auth.HandleRequestFail(nil, nil)),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived response with a nil failure result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = auth.HandleRequestFail(nil, nil)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived empty result without a response": {
			onTicketReceived: setTicketResult(&auth.HandleRequestResult{}),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived empty result without a response and an ExternalFailurePath": {
			failurePath:      "/account/external-failure",
			onTicketReceived: setTicketResult(&auth.HandleRequestResult{}),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived response with an empty result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived no result without a response": {
			onTicketReceived: setTicketResult(auth.HandleRequestNoResult()),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived no result without a response and an ExternalFailurePath": {
			failurePath:      "/account/external-failure",
			onTicketReceived: setTicketResult(auth.HandleRequestNoResult()),
			wantHandled:      false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived response with a no result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = auth.HandleRequestNoResult()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived bare Handled result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Handled: true}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
		},
		"TicketReceived bare Skipped result without a response": {
			onTicketReceived: setTicketResult(&auth.HandleRequestResult{Skipped: true}),
			wantHandled:      false, wantStatus: http.StatusAccepted, wantNext: true,
		},
		"TicketReceived response with a bare Skipped result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Skipped: true}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived failure result without a response": {
			onTicketReceived: setTicketResult(auth.HandleRequestFail(errEvent, nil)),
			wantHandled:      false, wantErrIs: errEvent, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived ticket result signs in and redirects": {
			onTicketReceived: setTicketResult(otherTicketResult()),
			wantHandled:      true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
		},
		"TicketReceived replaced principal without a result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = newPrincipal
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantPrincipal: newPrincipal,
		},
		"TicketReceived replaced principal with a success result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = newPrincipal
				ctx.Success()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantPrincipal: newPrincipal,
		},
		"TicketReceived replaced principal with a ticket result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = newPrincipal
				ctx.Result = otherTicketResult()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantPrincipal: newPrincipal,
		},
		"TicketReceived replaced properties with a ticket result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = auth.NewProperties()
				ctx.Result = otherTicketResult()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantReplaced: true,
		},
		"TicketReceived nil principal without a result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal without a result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil principal with a success result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Success()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal with a success result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Success()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil principal with a ticket result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Result = auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", auth.NewProperties()))
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal with a ticket result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Result = auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", auth.NewProperties()))
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil principal from the remote step": {
			nilPrincipal: true,
			wantHandled:  false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal from the remote step and an ExternalFailurePath": {
			failurePath:  "/account/external-failure",
			nilPrincipal: true,
			wantHandled:  false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived supplies the principal the remote step left nil": {
			nilPrincipal: true,
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = newPrincipal
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantPrincipal: newPrincipal,
		},
		"TicketReceived nil principal with a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived nil principal with a response and a success result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Success()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived nil principal with Handled": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.HandleResponse()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
		},
		"TicketReceived nil principal with Skipped": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.SkipHandler()
				return nil
			},
			wantHandled: false, wantStatus: http.StatusAccepted, wantNext: true,
		},
		"TicketReceived nil principal with Fail": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Fail(errEvent)
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrIsNot: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal with an event error": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				return errEvent
			},
			wantHandled: false, wantErrIs: errEvent, wantErrIsNot: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil principal with a no result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Result = auth.HandleRequestNoResult()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties without a result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties after a ticket with nil properties": {
			nilProperties: true,
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties without a result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil properties with a success result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Success()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties with a success result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Success()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil properties with a ticket result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Result = auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", auth.NewProperties()))
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties with a ticket result and an ExternalFailurePath": {
			failurePath: "/account/external-failure",
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Result = auth.HandleRequestSuccess(auth.NewTicket(claims.NewClaimsPrincipal(), "ext", auth.NewProperties()))
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilProperties,
			wantStatus: http.StatusFound, wantLocation: "/account/external-failure?error=" + auth.ExternalLoginFailedError,
		},
		"TicketReceived nil principal and nil properties": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Principal = nil
				ctx.Properties = nil
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: errTextNilPrincipal,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties with a response": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived nil properties with a response and a success result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Success()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The TicketReceived event wrote a response without marking the result Handled",
		},
		"TicketReceived nil properties with Handled": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.HandleResponse()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
		},
		"TicketReceived nil properties with Skipped": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.SkipHandler()
				return nil
			},
			wantHandled: false, wantStatus: http.StatusAccepted, wantNext: true,
		},
		"TicketReceived nil properties with Fail": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Fail(errEvent)
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrIsNot: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties with an event error": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				return errEvent
			},
			wantHandled: false, wantErrIs: errEvent, wantErrIsNot: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event.",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived nil properties with a no result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = nil
				ctx.Result = auth.HandleRequestNoResult()
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantErrText: "An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n",
		},
		"TicketReceived replaced properties without a result": {
			onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
				ctx.Properties = auth.NewProperties()
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/home", wantSignIns: 1,
			wantReplaced: true,
		},
		"AccessDenied error bypasses a skipping RemoteFailure": {
			accessDenied: true,
			onAccessDenied: func(*authevents.AccessDeniedContext[*RemoteOptions]) error {
				return errEvent
			},
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.SkipHandler()
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrText: "An error was returned from the AccessDenied event",
			wantStatus: http.StatusInternalServerError,
		},
		"AccessDenied error after a response": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return errEvent
			},
			wantHandled: true, wantErrIs: errEvent,
			wantStatus: http.StatusFound, wantLocation: "/custom",
		},
		"AccessDenied response without result and no AccessDeniedPath": {
			accessDenied: true,
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/custom",
			wantWarn: "The AccessDenied event wrote a response without marking the result Handled",
		},
		"AccessDenied response without result and an AccessDeniedPath": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				customRedirect(ctx.Response, ctx.Request)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusFound, wantLocation: "/custom",
			wantWarn: "The AccessDenied event wrote a response without marking the result Handled",
		},
		"RemoteFailure failure result without a response": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Result = auth.HandleRequestFail(errEvent, nil)
				return nil
			},
			wantHandled: false, wantErrIs: errEvent, wantErrText: "An error was returned from the RemoteFailure event",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n", wantFailureCalls: 1,
		},
		"AccessDenied response with a failure result": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = auth.HandleRequestFail(errEvent, nil)
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn:        "The AccessDenied event wrote a response without marking the result Handled",
			wantWarnFailure: errEvent,
		},
		"RemoteFailure empty result without a response": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: false, wantErrIs: errAccessDenied, wantErrText: "An error was encountered while handling the remote login",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n", wantFailureCalls: 1,
		},
		"RemoteFailure empty result that clears the failure": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Failure = nil
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantOriginalErr: true, wantErrText: "No authentication ticket is available",
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n", wantFailureCalls: 1,
		},
		"RemoteFailure response with an empty result": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: true, wantErrIs: errAccessDenied,
			wantStatus: http.StatusForbidden, wantBody: "account is disabled\n", wantFailureCalls: 1,
			wantWarn: "The RemoteFailure event wrote a response without marking the result Handled",
		},
		"RemoteFailure response with a bare Skipped result": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Skipped: true}
				return nil
			},
			wantHandled: true, wantErrIs: errAccessDenied,
			wantStatus: http.StatusForbidden, wantBody: "account is disabled\n", wantFailureCalls: 1,
			wantWarn: "The RemoteFailure event wrote a response without marking the result Handled",
		},
		"RemoteFailure bare Handled result": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Handled: true}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n", wantFailureCalls: 1,
		},
		"RemoteFailure bare Skipped result without a response": {
			accessDenied: true,
			onRemoteFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Result = &auth.HandleRequestResult{Skipped: true}
				return nil
			},
			wantHandled: false, wantStatus: http.StatusAccepted, wantNext: true, wantFailureCalls: 1,
		},
		"AccessDenied empty result without a response": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: false, wantErrIs: wicket.InvalidOperationException, wantInvalidState: true,
			wantStatus: http.StatusInternalServerError, wantBody: "External login failed.\n", wantFailureCalls: 1,
		},
		"AccessDenied response with an empty result": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The AccessDenied event wrote a response without marking the result Handled",
		},
		"AccessDenied response with a bare Skipped result": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Skipped: true}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
			wantWarn: "The AccessDenied event wrote a response without marking the result Handled",
		},
		"AccessDenied bare Handled result": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				http.Error(ctx.Response, "account is disabled", http.StatusForbidden)
				ctx.Result = &auth.HandleRequestResult{Handled: true}
				return nil
			},
			wantHandled: true, wantStatus: http.StatusForbidden, wantBody: "account is disabled\n",
		},
		"AccessDenied bare Skipped result without a response": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			onAccessDenied: func(ctx *authevents.AccessDeniedContext[*RemoteOptions]) error {
				ctx.Result = &auth.HandleRequestResult{Skipped: true}
				return nil
			},
			wantHandled: false, wantStatus: http.StatusAccepted, wantNext: true,
		},
		"AccessDenied default redirects to AccessDeniedPath": {
			accessDenied: true, accessDeniedPath: "/account/denied",
			wantHandled: true, wantStatus: http.StatusFound,
			wantLocation: "http://example.com/account/denied?ReturnUrl=%2Fhome",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			t.Run("middleware", func(t *testing.T) {
				var failureCalls atomic.Int32
				var issued atomic.Pointer[signInCall]
				recorder := &signInRecorder{}
				logs := &lockedBuffer{}
				logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

				schemes := NewSchemeProvider(auth.NewOptions())
				require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
				provider := eventScope(recorder)
				provider.factories["ext"] = func() auth.Handler {
					return &eventErrorsHandler{RemoteHandler: buildEventErrorsHandler(tc, logger, &failureCalls, &issued)}
				}
				provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

				var nextCalled atomic.Bool
				downstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					nextCalled.Store(true)
					w.WriteHeader(http.StatusAccepted)
				})
				pipeline := Middleware(schemes, logger, tc.failurePath)(downstream)

				var writeHeaders atomic.Int32
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r = r.WithContext(hosting.ContextWithScope(r.Context(), provider))
					pipeline.ServeHTTP(&writeHeaderCounter{ResponseWriter: w, calls: &writeHeaders}, r)
				}))
				errorLog := &lockedBuffer{}
				srv.Config.ErrorLog = log.New(errorLog, "", 0)
				srv.Start()

				client := srv.Client()
				client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				resp, err := client.Get(srv.URL + "/signin-ext")
				require.NoError(t, err)
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				_ = resp.Body.Close()
				srv.Close()

				require.Equal(t, tc.wantStatus, resp.StatusCode, "client status")
				location := resp.Header.Get("Location")
				if strings.HasPrefix(tc.wantLocation, "http://example.com") {
					location = strings.Replace(location, srv.URL, "http://example.com", 1)
				}
				require.Equal(t, tc.wantLocation, location, "client Location")
				if tc.wantBody != "" {
					require.Equal(t, tc.wantBody, string(body), "client body")
				}
				require.Equal(t, int32(1), writeHeaders.Load(), "WriteHeader calls")
				require.NotContains(t, errorLog.String(), "superfluous", "server ErrorLog")
				require.Equal(t, tc.wantNext, nextCalled.Load(), "downstream runs")
				tc.requireSignIns(t, recorder, issued.Load())
				require.Equal(t, tc.wantFailureCalls, failureCalls.Load(), "RemoteFailure calls")

				out := logs.String()
				if tc.wantWarn != "" {
					require.Contains(t, out, tc.wantWarn, "handler warning")
					require.Contains(t, out, "scheme=ext", "warning names the scheme")
				} else if tc.wantErrIs == nil {
					require.Empty(t, out, "no warning")
				}
				if tc.wantWarnFailure != nil {
					require.Contains(t, out, `failure="`+tc.wantWarnFailure.Error()+`"`, "warning carries the failure")
				} else {
					require.NotContains(t, out, "failure=")
				}
				if tc.wantErrIs != nil {
					require.Contains(t, out, `msg="request-handler processing failed"`, "middleware logs the leg failure")
					require.Contains(t, out, tc.wantErrIs.Error(), "middleware log carries the failure")
				} else {
					require.NotContains(t, out, "request-handler processing failed")
				}
			})

			t.Run("HandleRequest", func(t *testing.T) {
				var failureCalls atomic.Int32
				var issued atomic.Pointer[signInCall]
				recorder := &signInRecorder{}
				request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
				request = request.WithContext(hosting.ContextWithScope(request.Context(), eventScope(recorder)))
				h := buildEventErrorsHandler(tc, common.NewTestLogger(), &failureCalls, &issued)
				h.request = request
				h.response = httptest.NewRecorder()

				handled, err := h.HandleRequest()

				require.Equal(t, tc.wantHandled, handled, "handled")
				tc.requireSignIns(t, recorder, issued.Load())
				require.Equal(t, tc.wantFailureCalls, failureCalls.Load(), "RemoteFailure calls")
				if tc.wantErrIs == nil {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, tc.wantErrIs)
				if tc.wantErrIsNot != nil {
					require.NotErrorIs(t, err, tc.wantErrIsNot)
				}
				if errors.Is(tc.wantErrIs, authevents.ErrFailWithoutError) {
					require.ErrorIs(t, err, wicket.InvalidOperationException)
				} else {
					require.NotErrorIs(t, err, authevents.ErrFailWithoutError)
				}
				if tc.wantOriginalErr {
					require.ErrorIs(t, err, errAccessDenied, "the original remote failure stays in the chain")
				}
				if tc.wantInvalidState {
					require.Contains(t, err.Error(), "Invalid return state")
				} else {
					require.NotContains(t, err.Error(), "Invalid return state", "event error must not be wrapped as an invalid return state")
				}
				if tc.wantErrText != "" {
					require.Contains(t, err.Error(), tc.wantErrText)
				}
			})
		})
	}
}

// propertiesSignInHandler is an auth.SignInHandler that dereferences the
// properties it signs in with, as real handlers may.
type propertiesSignInHandler struct {
	auth.Handler // nil: only Initialize and SignIn are called
	signIns      *atomic.Int32
}

func (*propertiesSignInHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}

func (h *propertiesSignInHandler) SignIn(_ *claims.ClaimsPrincipal, properties *auth.Properties) error {
	h.signIns.Add(1)
	_ = properties.Items[AuthSchemeKey]
	return nil
}

// TestRemoteHandlerNilPropertiesNeverReachSignInHandler drives HandleRequest
// through the real Service to a sign-in handler that dereferences properties.
func TestRemoteHandlerNilPropertiesNeverReachSignInHandler(t *testing.T) {
	t.Parallel()

	for name, clearProperties := range map[string]bool{"kept": false, "nil": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var signIns, failureCalls atomic.Int32
			var issued atomic.Pointer[signInCall]
			schemes := NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewScheme("cookies", "handler")))
			provider := eventScope(&signInRecorder{})
			provider.factories["cookies"] = func() auth.Handler {
				return &propertiesSignInHandler{signIns: &signIns}
			}
			provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(NewService(schemes, NewHandlerProvider(schemes, provider)))

			tc := eventErrorsCase{
				onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
					if clearProperties {
						ctx.Properties = nil
					}
					return nil
				},
			}
			request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			response := httptest.NewRecorder()
			h := buildEventErrorsHandler(tc, common.NewTestLogger(), &failureCalls, &issued)
			h.request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			h.response = response

			var handled bool
			var err error
			require.NotPanics(t, func() { handled, err = h.HandleRequest() })
			require.Zero(t, failureCalls.Load(), "RemoteFailure calls")
			if clearProperties {
				require.False(t, handled)
				require.ErrorIs(t, err, wicket.InvalidOperationException)
				require.ErrorContains(t, err, "No properties are available to sign in with after the TicketReceived event. ")
				require.Zero(t, signIns.Load(), "SignIn calls")
				require.Empty(t, response.Header().Get("Location"))
				return
			}
			require.NoError(t, err)
			require.True(t, handled)
			require.Equal(t, int32(1), signIns.Load(), "SignIn calls")
			require.Equal(t, "/home", response.Header().Get("Location"))
		})
	}
}

// storingSignInHandler is a sign-in handler that keeps the identity it signs in
// and authenticates it, as a cookie handler does across requests.
type storingSignInHandler struct {
	auth.Handler // nil: only the methods below are called
	stored       *atomic.Pointer[signInCall]
}

func (*storingSignInHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}

// SignIn stores a copy, so nothing written to properties afterwards counts.
func (h *storingSignInHandler) SignIn(principal *claims.ClaimsPrincipal, properties *auth.Properties) error {
	h.stored.Store(&signInCall{principal: principal, properties: properties.Clone(), left: properties})
	return nil
}

func (h *storingSignInHandler) Authenticate() (*auth.Result, error) {
	call := h.stored.Load()
	if call == nil {
		return auth.NoResult(), nil
	}
	return auth.Success(auth.NewTicket(call.principal, "cookies", call.properties)), nil
}

// TestRemoteHandlerMarksPropertiesSignedInWith drives the callback and then, in
// a second request, authenticates with the remote scheme, both through the real
// Service: whatever properties the TicketReceived event leaves, the identity
// signed in must be recognised as issued by the remote scheme.
func TestRemoteHandlerMarksPropertiesSignedInWith(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		newProperties func() *auth.Properties  // the event replaces the properties
		edit          func(p *auth.Properties) // the event edits the properties in place
		wantItems     map[string]string
	}{
		"not replaced": {
			wantItems: map[string]string{AuthSchemeKey: "ext"},
		},
		"nil Items": {
			newProperties: func() *auth.Properties { return &auth.Properties{} },
			wantItems:     map[string]string{AuthSchemeKey: "ext"},
		},
		"no marker": {
			newProperties: func() *auth.Properties {
				properties := auth.NewProperties()
				properties.Items["tenant"] = "a"
				return properties
			},
			wantItems: map[string]string{AuthSchemeKey: "ext", "tenant": "a"},
		},
		"marker of another scheme": {
			newProperties: func() *auth.Properties {
				properties := auth.NewProperties()
				properties.Items[AuthSchemeKey] = "other"
				return properties
			},
			wantItems: map[string]string{AuthSchemeKey: "ext"},
		},
		"nil Items in place": {
			edit:      func(p *auth.Properties) { p.Items = nil },
			wantItems: map[string]string{AuthSchemeKey: "ext"},
		},
		"marker of another scheme in place": {
			edit:      func(p *auth.Properties) { p.Items[AuthSchemeKey] = "other" },
			wantItems: map[string]string{AuthSchemeKey: "ext"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var failureCalls atomic.Int32
			var issued, stored atomic.Pointer[signInCall]
			var row eventErrorsCase
			if tc.newProperties != nil {
				row.onTicketReceived = func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
					ctx.Properties = tc.newProperties()
					return nil
				}
			} else if tc.edit != nil {
				row.onTicketReceived = func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
					tc.edit(ctx.Properties)
					return nil
				}
			}

			// newScope is one request's scope, with its own handler cache.
			newScope := func() (*keyedProvider, *Service) {
				schemes := NewSchemeProvider(auth.NewOptions())
				require.NoError(t, schemes.AddScheme(auth.NewScheme("cookies", "handler")))
				require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
				provider := eventScope(&signInRecorder{})
				provider.factories["cookies"] = func() auth.Handler { return &storingSignInHandler{stored: &stored} }
				provider.factories["ext"] = func() auth.Handler {
					h := &eventErrorsHandler{RemoteHandler: buildEventErrorsHandler(row, common.NewTestLogger(), &failureCalls, &issued)}
					h.HandlerOverride = h.RemoteHandler
					return h
				}
				svc := NewService(schemes, NewHandlerProvider(schemes, provider))
				provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(svc)
				return provider, svc
			}

			provider, svc := newScope()
			request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			response := httptest.NewRecorder()
			handler, err := svc.handlers.GetHandler(request, response, "ext")
			require.NoError(t, err)
			handled, err := handler.(*eventErrorsHandler).HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)
			require.Equal(t, http.StatusFound, response.Code)
			require.Equal(t, "/home", response.Header().Get("Location"))
			call := stored.Load()
			require.NotNil(t, call, "SignIn is called")
			require.Equal(t, tc.wantItems, call.properties.Items)
			want := issued.Load().properties
			if tc.newProperties != nil {
				want = issued.Load().left
			}
			require.Same(t, want, call.left, "SignIn properties")

			provider, svc = newScope()
			request = httptest.NewRequest(http.MethodGet, "http://example.com/home", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			result, err := svc.Authenticate(request, httptest.NewRecorder(), "ext")
			require.NoError(t, err)
			require.True(t, result.Succeeded(), "authenticating with the remote scheme")
			require.Equal(t, "ext", result.Ticket.Scheme)
			require.Same(t, call.principal, result.Ticket.Principal)
		})
	}
}

// TestRemoteHandlerMarksPropertiesBeforeTicketReceived covers the marker written
// before the TicketReceived event: the event sees it on the ticket's own
// properties, whether or not the remote step left them or their Items nil, and
// the identity signed in authenticates with the remote scheme in a second
// request.
func TestRemoteHandlerMarksPropertiesBeforeTicketReceived(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		nilItems      bool
		nilProperties bool
		wantLocation  string
	}{
		// nil Items cannot carry a redirect URI, so the redirect falls back to the default "/".
		"nil Items": {nilItems: true, wantLocation: "/"},
		// Nor can nil properties, which are defaulted before the event.
		"nil Properties": {nilProperties: true, wantLocation: "/"},
		"non-nil Items":  {wantLocation: "/home"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wantItems := map[string]string{AuthSchemeKey: "ext"}
			var failureCalls atomic.Int32
			var issued, stored atomic.Pointer[signInCall]
			var seen *auth.Properties       // the instance in the event's context
			var seenItems map[string]string // its Items, copied during the event
			row := eventErrorsCase{
				nilItems:      tc.nilItems,
				nilProperties: tc.nilProperties,
				onTicketReceived: func(ctx *authevents.TicketReceivedContext[*RemoteOptions]) error {
					seen, seenItems = ctx.Properties, maps.Clone(ctx.Properties.Items)
					return nil
				},
			}

			// newScope is one request's scope, with its own handler cache.
			newScope := func() (*keyedProvider, *Service) {
				schemes := NewSchemeProvider(auth.NewOptions())
				require.NoError(t, schemes.AddScheme(auth.NewScheme("cookies", "handler")))
				require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
				provider := eventScope(&signInRecorder{})
				provider.factories["cookies"] = func() auth.Handler { return &storingSignInHandler{stored: &stored} }
				provider.factories["ext"] = func() auth.Handler {
					h := &eventErrorsHandler{RemoteHandler: buildEventErrorsHandler(row, common.NewTestLogger(), &failureCalls, &issued)}
					h.HandlerOverride = h.RemoteHandler
					return h
				}
				svc := NewService(schemes, NewHandlerProvider(schemes, provider))
				provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(svc)
				return provider, svc
			}

			provider, svc := newScope()
			request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			response := httptest.NewRecorder()
			handler, err := svc.handlers.GetHandler(request, response, "ext")
			require.NoError(t, err)
			handled, err := handler.(*eventErrorsHandler).HandleRequest()
			require.NoError(t, err)
			require.True(t, handled)
			require.Zero(t, failureCalls.Load(), "RemoteFailure calls")
			if tc.nilProperties {
				require.Nil(t, issued.Load().properties, "properties the remote step yields")
				require.NotNil(t, seen, "properties in the event")
			} else {
				require.Same(t, issued.Load().properties, seen, "properties in the event")
			}
			require.Equal(t, wantItems, seenItems, "Items in the event")
			call := stored.Load()
			require.NotNil(t, call, "SignIn is called")
			require.Same(t, seen, call.left, "SignIn properties")
			require.Equal(t, wantItems, call.properties.Items, "Items signed in")
			require.Equal(t, http.StatusFound, response.Code)
			require.Equal(t, tc.wantLocation, response.Header().Get("Location"))

			provider, svc = newScope()
			request = httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			result, err := svc.Authenticate(request, httptest.NewRecorder(), "ext")
			require.NoError(t, err)
			require.True(t, result.Succeeded(), "authenticating with the remote scheme")
			require.Equal(t, "ext", result.Ticket.Scheme)
			require.Same(t, call.principal, result.Ticket.Principal)
		})
	}
}

// TestRemoteHandlerLeavesPropertiesUnmarkedWithoutSignIn covers the outcomes
// that do not sign in: a replacement instance is left as the event made it.
func TestRemoteHandlerLeavesPropertiesUnmarkedWithoutSignIn(t *testing.T) {
	t.Parallel()

	errEvent := errors.New("host event failed")
	type ticketContext = authevents.TicketReceivedContext[*RemoteOptions]
	cases := map[string]func(ctx *ticketContext) error{
		"event error":   func(*ticketContext) error { return errEvent },
		"nil principal": func(ctx *ticketContext) error { ctx.Principal = nil; return nil },
		"Handled":       func(ctx *ticketContext) error { ctx.HandleResponse(); return nil },
		"Skipped":       func(ctx *ticketContext) error { ctx.SkipHandler(); return nil },
		"Failure":       func(ctx *ticketContext) error { ctx.Fail(errEvent); return nil },
		"empty result":  func(ctx *ticketContext) error { ctx.Result = auth.HandleRequestNoResult(); return nil },
		"committed response": func(ctx *ticketContext) error {
			customRedirect(ctx.Response, ctx.Request)
			return nil
		},
	}
	for name, event := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var failureCalls atomic.Int32
			var issued atomic.Pointer[signInCall]
			replacement := &auth.Properties{}
			recorder := &signInRecorder{}
			h := buildEventErrorsHandler(eventErrorsCase{
				onTicketReceived: func(ctx *ticketContext) error {
					ctx.Properties = replacement
					return event(ctx)
				},
			}, common.NewTestLogger(), &failureCalls, &issued)
			request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			h.request = request.WithContext(hosting.ContextWithScope(request.Context(), eventScope(recorder)))
			h.response = httptest.NewRecorder()

			_, _ = h.HandleRequest()

			require.Same(t, replacement, issued.Load().left, "the event runs")
			require.Empty(t, recorder.recorded(), "SignIn calls")
			require.Nil(t, replacement.Items)
		})
	}
}
