// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// resultCapturingHandler records what HandleRequest reports to the middleware.
// The fields are read only after the server is closed.
type resultCapturingHandler struct {
	*remoteFailureTestHandler
	calls   *atomic.Int32
	handled *bool
	err     *error
}

func (h *resultCapturingHandler) HandleRequest() (bool, error) {
	h.calls.Add(1)
	handled, err := h.remoteFailureTestHandler.HandleRequest()
	*h.handled, *h.err = handled, err
	return handled, err
}

// countingSignInService counts the sign-ins made through it.
type countingSignInService struct {
	noopSignInService
	signIns *atomic.Int32
}

func (s countingSignInService) SignIn(*http.Request, http.ResponseWriter, string, *claims.ClaimsPrincipal, *auth.Properties) error {
	s.signIns.Add(1)
	return nil
}

// TestRemoteAuthenticateCommitPropagation drives a real server through the
// authentication middleware to a remote callback whose remote authenticate
// step writes (or not) a response and then returns Skipped, None (DW-518) or
// success (DW-519). A response the step committed must be the only one the
// client receives; an uncommitted step keeps the ordinary behaviour. Results
// with a nil embedded Result are covered too: empty ones fail the leg (DW-553).
func TestRemoteAuthenticateCommitPropagation(t *testing.T) {
	t.Parallel()

	const (
		skipWarn    = "The remote authenticate step wrote a response before returning Skipped or None"
		successWarn = "The remote authenticate step wrote a response before returning success"
		failWarn    = "The remote authenticate step wrote a response before failing"
		eventWarn   = "The TicketReceived event wrote a response"
	)
	errEvent := errors.New("ticket event failed")
	type ticketCtx = authevents.TicketReceivedContext[*RemoteOptions]

	writeNothing := func(http.ResponseWriter) {}
	write400 := func(w http.ResponseWriter) { http.Error(w, "remote callback rejected", http.StatusBadRequest) }
	write103 := func(w http.ResponseWriter) { w.WriteHeader(http.StatusEarlyHints) }
	skipped := func() *auth.HandleRequestResult { return auth.SkipHandler() }
	none := func() *auth.HandleRequestResult { return auth.HandleRequestNoResult() }
	empty := func() *auth.HandleRequestResult { return &auth.HandleRequestResult{} }
	bareHandled := func() *auth.HandleRequestResult { return &auth.HandleRequestResult{Handled: true} }
	bareSkipped := func() *auth.HandleRequestResult { return &auth.HandleRequestResult{Skipped: true} }
	success := func() *auth.HandleRequestResult {
		result, _ := successOverride{returnUri: "/home"}.HandleRemoteAuthenticate()
		return result
	}

	cases := map[string]struct {
		write    func(http.ResponseWriter)
		result   func() *auth.HandleRequestResult
		onTicket func(*ticketCtx) error

		wantHandled  bool
		wantErrIs    error
		wantErrText  string
		wantFailures int32 // RemoteFailure events
		wantEvents   int32
		wantSignIns  int32
		wantNext     bool
		wantStatus   int
		wantBody     string
		wantLocation string
		wantWarn     string
		wantLog      string
		wantHeaders  int32
	}{
		"written then skipped": {
			write: write400, result: skipped,
			wantHandled: true, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: skipWarn, wantHeaders: 1,
		},
		"written then none": {
			write: write400, result: none,
			wantHandled: true, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: skipWarn, wantHeaders: 1,
		},
		"not written then skipped": {
			write: writeNothing, result: skipped,
			wantNext: true, wantStatus: 418, wantBody: "downstream", wantHeaders: 1,
		},
		"not written then none": {
			write: writeNothing, result: none,
			wantNext: true, wantStatus: 418, wantBody: "downstream", wantHeaders: 1,
		},
		"informational then skipped": {
			write: write103, result: skipped,
			wantNext: true, wantStatus: 418, wantBody: "downstream", wantHeaders: 2,
		},
		"informational then none": {
			write: write103, result: none,
			wantNext: true, wantStatus: 418, wantBody: "downstream", wantHeaders: 2,
		},
		"written then success": {
			write: write400, result: success,
			wantHandled: true, wantEvents: 1, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: successWarn, wantHeaders: 1,
		},
		"written then success, event skipped": {
			write: write400, result: success,
			onTicket:    func(ctx *ticketCtx) error { ctx.SkipHandler(); return nil },
			wantHandled: true, wantEvents: 1, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: successWarn, wantHeaders: 1,
		},
		"written then success, event handled": {
			write: write400, result: success,
			onTicket:    func(ctx *ticketCtx) error { ctx.HandleResponse(); return nil },
			wantHandled: true, wantEvents: 1, wantStatus: 400, wantBody: "remote callback rejected\n", wantHeaders: 1,
		},
		"written then success, event error": {
			write: write400, result: success,
			onTicket:    func(*ticketCtx) error { return errEvent },
			wantHandled: true, wantErrIs: errEvent, wantEvents: 1, wantStatus: 400, wantBody: "remote callback rejected\n", wantHeaders: 1,
		},
		"written then success, event failed": {
			write: write400, result: success,
			onTicket:    func(ctx *ticketCtx) error { ctx.Fail(errEvent); return nil },
			wantHandled: true, wantEvents: 1, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: successWarn, wantLog: errEvent.Error(), wantHeaders: 1,
		},
		"not written then success": {
			write: writeNothing, result: success,
			wantHandled: true, wantEvents: 1, wantSignIns: 1, wantStatus: 302, wantLocation: "/home", wantHeaders: 1,
		},
		"informational then success": {
			write: write103, result: success,
			wantHandled: true, wantEvents: 1, wantSignIns: 1, wantStatus: 302, wantLocation: "/home", wantHeaders: 2,
		},
		"not written then success, event writes": {
			write: writeNothing, result: success,
			onTicket: func(ctx *ticketCtx) error {
				http.Error(ctx.Response, "event response", http.StatusConflict)
				return nil
			},
			wantHandled: true, wantEvents: 1, wantStatus: 409, wantBody: "event response\n", wantWarn: eventWarn, wantHeaders: 1,
		},
		"not written then empty": {
			write: writeNothing, result: empty,
			wantErrIs: wicket.InvalidOperationException, wantErrText: "Invalid return state", wantFailures: 1,
			wantStatus: 500, wantBody: "External login failed.\n", wantHeaders: 1,
		},
		"written then empty": {
			write: write400, result: empty,
			wantHandled: true, wantErrIs: wicket.InvalidOperationException, wantErrText: "Invalid return state", wantFailures: 1,
			wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: failWarn, wantHeaders: 1,
		},
		"written then bare handled": {
			write: write400, result: bareHandled,
			wantHandled: true, wantStatus: 400, wantBody: "remote callback rejected\n", wantHeaders: 1,
		},
		"written then bare skipped": {
			write: write400, result: bareSkipped,
			wantHandled: true, wantStatus: 400, wantBody: "remote callback rejected\n", wantWarn: skipWarn, wantHeaders: 1,
		},
		"not written then bare skipped": {
			write: writeNothing, result: bareSkipped,
			wantNext: true, wantStatus: 418, wantBody: "downstream", wantHeaders: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var calls, events, failures, signIns, writeHeaders atomic.Int32
			var nextCalled atomic.Bool
			var handled bool
			var handleErr error
			handlerLog := &lockedBuffer{}

			schemes := NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
			provider := newKeyedProvider()
			provider.factories["ext"] = func() auth.Handler {
				h := newRemoteFailureTestHandler(nil)
				h.Logger = slog.New(slog.NewTextHandler(handlerLog, nil))
				h.Handler.Events = &RemoteEvents[*RemoteOptions]{OnTicketReceived: func(ctx *ticketCtx) error {
					events.Add(1)
					if tc.onTicket != nil {
						return tc.onTicket(ctx)
					}
					return nil
				}, OnRemoteFailure: func(*authevents.RemoteFailureContext[*RemoteOptions]) error {
					failures.Add(1)
					return nil
				}}
				h.remoteOverride = funcRemoteOverride(func() (*auth.HandleRequestResult, error) {
					tc.write(h.Response())
					return tc.result(), nil
				})
				return &resultCapturingHandler{
					remoteFailureTestHandler: &remoteFailureTestHandler{RemoteHandler: h},
					calls:                    &calls, handled: &handled, err: &handleErr,
				}
			}
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(NewHandlerProvider(schemes, provider))
			provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(countingSignInService{signIns: &signIns})

			downstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled.Store(true)
				w.WriteHeader(http.StatusTeapot)
				_, _ = io.WriteString(w, "downstream")
			})
			pipeline := Middleware(schemes, common.NewTestLogger(), "")(downstream)

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r = r.WithContext(hosting.ContextWithScope(r.Context(), provider))
				pipeline.ServeHTTP(&writeHeaderCounter{ResponseWriter: w, calls: &writeHeaders}, r)
			}))
			errorLog := &lockedBuffer{}
			srv.Config.ErrorLog = log.New(errorLog, "", 0)
			srv.Start()
			defer srv.Close()

			client := srv.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := client.Get(srv.URL + "/signin-ext")
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			srv.Close()
			require.NoError(t, err)

			require.Equal(t, int32(1), calls.Load(), "HandleRequest calls")
			require.Equal(t, tc.wantHandled, handled, "handled")
			if tc.wantErrIs != nil {
				require.ErrorIs(t, handleErr, tc.wantErrIs)
				require.Contains(t, handleErr.Error(), tc.wantErrText)
			} else {
				require.NoError(t, handleErr)
			}
			require.Equal(t, tc.wantEvents, events.Load(), "TicketReceived events")
			require.Equal(t, tc.wantFailures, failures.Load(), "RemoteFailure events")
			require.Equal(t, tc.wantSignIns, signIns.Load(), "sign-ins")
			require.Equal(t, tc.wantNext, nextCalled.Load(), "downstream called")
			require.Equal(t, tc.wantStatus, resp.StatusCode, "client status")
			if tc.wantBody != "" {
				require.Equal(t, tc.wantBody, string(body), "client body")
			}
			require.Equal(t, tc.wantLocation, resp.Header.Get("Location"), "client Location")
			require.Equal(t, tc.wantHeaders, writeHeaders.Load(), "WriteHeader calls")
			require.NotContains(t, errorLog.String(), "superfluous", "server ErrorLog")

			logged := handlerLog.String()
			if tc.wantWarn == "" {
				require.NotContains(t, logged, "level=WARN", "handler log")
				return
			}
			require.Equal(t, 1, strings.Count(logged, "level=WARN"), "handler warnings: %s", logged)
			require.Contains(t, logged, tc.wantWarn, "handler warning")
			require.Contains(t, logged, "scheme=ext", "handler warning scheme")
			require.Contains(t, logged, tc.wantLog, "handler log")
		})
	}
}
