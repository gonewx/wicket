// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

var errForbidRecursion = errors.New("Forbid re-entered the remote handler")

// forbidDepthHandler is a RemoteHandler whose Initialize injects the request,
// response and scheme white-box and whose Forbid counts how often the service
// enters it, failing instead of overflowing the stack when it re-enters.
type forbidDepthHandler struct {
	*RemoteHandler[*RemoteOptions]
	entries *atomic.Int32
}

func (h *forbidDepthHandler) Initialize(r *http.Request, w http.ResponseWriter, scheme *auth.Scheme) error {
	h.request = r
	h.response = w
	h.Scheme = scheme
	return nil
}

func (h *forbidDepthHandler) Forbid(properties *auth.Properties) error {
	if h.entries.Add(1) > 1 {
		return errForbidRecursion
	}
	return h.RemoteHandler.Forbid(properties)
}

// forbidSpyHandler records the Forbid calls forwarded to it.
type forbidSpyHandler struct {
	forbids atomic.Int32
}

func (h *forbidSpyHandler) Initialize(*http.Request, http.ResponseWriter, *auth.Scheme) error {
	return nil
}
func (h *forbidSpyHandler) Authenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (h *forbidSpyHandler) Challenge(*auth.Properties) error    { return nil }
func (h *forbidSpyHandler) Forbid(*auth.Properties) error {
	h.forbids.Add(1)
	return nil
}

// TestRemoteHandlerForbidDoesNotReenterItself drives Service.Forbid for a
// remote scheme. With no ForwardForbid, whatever its sign-in scheme, the
// handler must answer the forbid itself with 403, never resolve a scheme
// through the service again (DW-479): neither its own nor its sign-in scheme.
// A configured ForwardForbid still forwards the forbid, unchanged.
func TestRemoteHandlerForbidDoesNotReenterItself(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		signInScheme  string
		forwardForbid string
	}{
		"empty sign-in scheme":     {signInScheme: ""},
		"sign-in scheme is itself": {signInScheme: "ext"},
		"distinct sign-in scheme":  {signInScheme: "cookie"},
		"forward forbid to cookie": {forwardForbid: "cookie"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// A default forbid scheme pointing back at the remote scheme is
			// the worst case for an empty sign-in scheme.
			options := auth.NewOptions()
			options.DefaultForbidScheme = "ext"
			schemes := NewSchemeProvider(options)
			require.NoError(t, schemes.AddScheme(auth.NewScheme("ext", "handler")))
			require.NoError(t, schemes.AddScheme(auth.NewScheme("cookie", "handler")))

			var entries atomic.Int32
			spy := &forbidSpyHandler{}
			provider := newKeyedProvider()
			provider.factories["ext"] = func() auth.Handler {
				h := newRemoteFailureTestHandler(func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return nil })
				h.HandlerOverride = h
				h.Options.SetSignInScheme(tc.signInScheme)
				h.Options.SetForwardForbid(tc.forwardForbid)
				return &forbidDepthHandler{RemoteHandler: h, entries: &entries}
			}
			provider.factories["cookie"] = func() auth.Handler { return spy }
			handlers := NewHandlerProvider(schemes, provider)
			svc := NewService(schemes, handlers)
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)
			provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(svc)

			req := httptest.NewRequest(http.MethodGet, "/resource", nil)
			req = req.WithContext(hosting.ContextWithScope(req.Context(), provider))
			rec := httptest.NewRecorder()

			err := svc.Forbid(req, rec, "ext", auth.NewProperties())

			require.NoError(t, err)
			require.Equal(t, int32(1), entries.Load(), "remote handler Forbid entries")
			if tc.forwardForbid != "" {
				require.Equal(t, int32(1), spy.forbids.Load(), "forbids forwarded to ForwardForbid")
				require.NotEqual(t, http.StatusForbidden, rec.Code, "remote handler must not write 403")
				return
			}
			require.Equal(t, http.StatusForbidden, rec.Code, "status")
			require.Zero(t, spy.forbids.Load(), "forbids forwarded to the sign-in scheme")
		})
	}
}

// writingFailRemoteOverride is a RemoteHandlerOverride whose remote
// authenticate step writes a response through the handler's writer and then
// fails, either by returning an error or a failed result.
type writingFailRemoteOverride struct {
	h          *RemoteHandler[*RemoteOptions]
	failResult bool
}

func (o writingFailRemoteOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	http.Error(o.h.Response(), "remote callback rejected", http.StatusBadRequest)
	failure := errors.New("token exchange failed")
	if o.failResult {
		return auth.HandleRequestFail(failure, nil), nil
	}
	return nil, failure
}

func (writingFailRemoteOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }

// writingAccessDeniedRemoteOverride writes a response through the handler's
// writer and then fails through HandleAccessDeniedError.
type writingAccessDeniedRemoteOverride struct {
	h *RemoteHandler[*RemoteOptions]
}

func (o writingAccessDeniedRemoteOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	http.Error(o.h.Response(), "remote callback rejected", http.StatusBadRequest)
	return o.h.HandleAccessDeniedError(auth.NewProperties())
}

func (writingAccessDeniedRemoteOverride) CreateEvents() any {
	return NewRemoteEvents[*RemoteOptions]()
}

// TestRemoteAuthenticateWriteThenFailIsNotWrittenOver drives a real server
// through the authentication middleware to a remote callback whose
// HandleRemoteAuthenticate writes a response and then fails. The client must
// receive that response alone: neither the RemoteFailure path nor the
// middleware's failure write may follow it (DW-478).
func TestRemoteAuthenticateWriteThenFailIsNotWrittenOver(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		failResult   bool
		accessDenied bool
		onFailure    func(*authevents.RemoteFailureContext[*RemoteOptions]) error
	}{
		// The AccessDenied event writes nothing and fails: only the step's
		// own earlier write marks the leg committed.
		"access denied event error": {
			accessDenied: true,
			onFailure:    func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return nil },
		},
		"error return, RemoteFailure no-op": {
			onFailure: func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return nil },
		},
		"failed result, RemoteFailure no-op": {
			failResult: true,
			onFailure:  func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return nil },
		},
		"error return, RemoteFailure event error": {
			onFailure: func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return errors.New("event failed") },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
			provider := newKeyedProvider()
			provider.factories["ext"] = func() auth.Handler {
				h := newRemoteFailureTestHandler(tc.onFailure)
				h.remoteOverride = writingFailRemoteOverride{h: h, failResult: tc.failResult}
				if tc.accessDenied {
					h.Handler.Events.(*RemoteEvents[*RemoteOptions]).OnAccessDenied = func(*authevents.AccessDeniedContext[*RemoteOptions]) error {
						return errors.New("access denied event failed")
					}
					h.remoteOverride = writingAccessDeniedRemoteOverride{h: h}
				}
				return &remoteFailureTestHandler{RemoteHandler: h}
			}
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

			var nextCalled atomic.Bool
			downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled.Store(true) })
			pipeline := Middleware(schemes, common.NewTestLogger(), "")(downstream)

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
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			srv.Close()

			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "client status")
			require.Equal(t, "remote callback rejected\n", string(body), "client body")
			require.Equal(t, int32(1), writeHeaders.Load(), "WriteHeader calls")
			require.NotContains(t, errorLog.String(), "superfluous", "server ErrorLog")
			require.NotContains(t, string(body), "External login failed.", "middleware must not write")
			require.False(t, nextCalled.Load(), "downstream must not run")
		})
	}
}

// TestRemoteAuthenticateWriteThenFailEventStillRuns covers a RemoteFailure
// event that redirects and marks the result Handled after the remote
// authenticate step already wrote and failed: the event still runs, the leg is
// reported handled without an error, and the middleware writes nothing more.
// The event's own second write is not guarded (deferred, see spec).
func TestRemoteAuthenticateWriteThenFailEventStillRuns(t *testing.T) {
	t.Parallel()

	var eventRan atomic.Bool
	schemes := NewSchemeProvider(auth.NewOptions())
	require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
	provider := newKeyedProvider()
	provider.factories["ext"] = func() auth.Handler {
		h := newRemoteFailureTestHandler(func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
			eventRan.Store(true)
			http.Redirect(ctx.Response, ctx.Request, "/custom-error", http.StatusFound)
			ctx.HandleResponse()
			return nil
		})
		h.remoteOverride = writingFailRemoteOverride{h: h}
		return &remoteFailureTestHandler{RemoteHandler: h}
	}
	provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))

	var nextCalled atomic.Bool
	downstream := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled.Store(true) })
	pipeline := Middleware(schemes, common.NewTestLogger(), "")(downstream)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
	req = req.WithContext(hosting.ContextWithScope(req.Context(), provider))
	rec := httptest.NewRecorder()
	pipeline.ServeHTTP(rec, req)

	require.True(t, eventRan.Load(), "RemoteFailure event must still run")
	require.Equal(t, http.StatusBadRequest, rec.Code, "first status written wins")
	require.NotContains(t, rec.Body.String(), "External login failed.", "middleware must not write")
	require.False(t, nextCalled.Load(), "downstream must not run")
}

// TestHandleRemoteAuthenticateTrackedRestoresWriter checks that the tracker
// wrapping h.Response() is in place only while the remote authenticate step
// runs: the step sees it, and the handler's writer is the original afterwards,
// also when the step panics.
func TestHandleRemoteAuthenticateTrackedRestoresWriter(t *testing.T) {
	t.Parallel()

	for name, panics := range map[string]bool{"returns": false, "panics": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newRemoteFailureTestHandler(func(*authevents.RemoteFailureContext[*RemoteOptions]) error { return nil })
			rec := httptest.NewRecorder()
			h.request = httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			h.response = rec
			var seen http.ResponseWriter
			h.remoteOverride = funcRemoteOverride(func() (*auth.HandleRequestResult, error) {
				seen = h.Response()
				if panics {
					panic("remote authenticate step panicked")
				}
				return nil, errors.New("token exchange failed")
			})

			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_, _, _ = h.handleRemoteAuthenticateTracked()
			}()

			if panics {
				require.NotNil(t, recovered, "the step's panic must propagate")
			} else {
				require.Nil(t, recovered, "no panic expected")
			}
			require.IsType(t, &responseCommitTracker{}, seen, "writer seen by the step")
			require.Same(t, http.ResponseWriter(rec), h.Response(), "writer after the step")
		})
	}
}

// funcRemoteOverride adapts a function to auth.RemoteHandlerOverride.
type funcRemoteOverride func() (*auth.HandleRequestResult, error)

func (f funcRemoteOverride) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) { return f() }

func (funcRemoteOverride) CreateEvents() any { return NewRemoteEvents[*RemoteOptions]() }
