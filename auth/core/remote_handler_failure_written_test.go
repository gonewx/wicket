// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// remoteFailureTestHandler is a RemoteHandler whose Initialize injects the
// request, response and scheme white-box, so the middleware drives the real
// RemoteHandler.HandleRequest without an options monitor.
type remoteFailureTestHandler struct {
	*RemoteHandler[*RemoteOptions]
}

func (h *remoteFailureTestHandler) Initialize(r *http.Request, w http.ResponseWriter, scheme *auth.Scheme) error {
	h.request = r
	h.response = w
	h.Scheme = scheme
	return nil
}

// newRemoteFailureTestHandler builds a remote handler whose remote
// authenticate step always fails and whose RemoteFailure event is onFailure.
func newRemoteFailureTestHandler(onFailure func(*authevents.RemoteFailureContext[*RemoteOptions]) error) *RemoteHandler[*RemoteOptions] {
	h := &RemoteHandler[*RemoteOptions]{}
	h.Handler = &Handler[*RemoteOptions]{
		Options: NewRemoteOptions(),
		Clock:   common.NewMockSystemClock(),
		Logger:  common.NewTestLogger(),
	}
	h.Options.SetCallbackPath("/signin-ext")
	h.Scheme = auth.NewScheme("ext", "handler")
	h.remoteOverride = failingRemoteOverride{}
	h.Handler.Events = &RemoteEvents[*RemoteOptions]{OnRemoteFailure: onFailure}
	return h
}

// writeHeaderCounter wraps the server's writer outside the middleware and
// counts every WriteHeader call that reaches it.
type writeHeaderCounter struct {
	http.ResponseWriter
	calls *atomic.Int32
}

func (w *writeHeaderCounter) WriteHeader(code int) {
	w.calls.Add(1)
	w.ResponseWriter.WriteHeader(code)
}

// lockedBuffer is a goroutine-safe sink for the server's ErrorLog.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRemoteFailureEventWritesResponseWithoutHandled drives a real server
// through the authentication middleware to a remote callback whose
// RemoteFailure event writes a response. When the event forgets to mark the
// result Handled the client must still receive exactly one response — the
// event's — with no superfluous WriteHeader from the middleware's failure
// write; when the event writes nothing the middleware's 500 stands as before.
func TestRemoteFailureEventWritesResponseWithoutHandled(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		onFailure    func(*authevents.RemoteFailureContext[*RemoteOptions]) error
		wantStatus   int
		wantLocation string
	}{
		"event redirects without Handled": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				http.Redirect(ctx.Response, ctx.Request, "/custom-error", http.StatusFound)
				return nil
			},
			wantStatus:   http.StatusFound,
			wantLocation: "/custom-error",
		},
		"event writes nothing keeps middleware failure": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				return nil
			},
			wantStatus: http.StatusInternalServerError,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			schemes := NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("ext", "handler")))
			provider := newKeyedProvider()
			provider.factories["ext"] = func() auth.Handler {
				return &remoteFailureTestHandler{RemoteHandler: newRemoteFailureTestHandler(tc.onFailure)}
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
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			srv.Close()

			require.Equal(t, tc.wantStatus, resp.StatusCode, "client status")
			if tc.wantLocation != "" {
				require.Equal(t, tc.wantLocation, resp.Header.Get("Location"), "client Location")
			}
			require.Equal(t, int32(1), writeHeaders.Load(), "WriteHeader calls")
			require.NotContains(t, errorLog.String(), "superfluous", "server ErrorLog")
			require.False(t, nextCalled.Load(), "downstream must not run")
		})
	}
}

// TestHandleRequestRemoteFailureCommitMatrix covers the remaining
// RemoteFailure rows by calling HandleRequest directly: a response written by
// the event is reported handled whatever Result says, while an event that
// writes nothing (or only an informational 1xx) keeps the unhandled failure.
func TestHandleRequestRemoteFailureCommitMatrix(t *testing.T) {
	t.Parallel()

	eventFailure := errors.New("event failure")
	redirect := func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) {
		http.Redirect(ctx.Response, ctx.Request, "/custom-error", http.StatusFound)
	}
	cases := map[string]struct {
		onFailure   func(*authevents.RemoteFailureContext[*RemoteOptions]) error
		wantHandled bool
		wantErr     bool
		wantErrIs   error
		wantErrText string
	}{
		"written without result": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				redirect(ctx)
				return nil
			},
			wantHandled: true, wantErr: true, wantErrText: "token exchange failed",
		},
		"written and skipped": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				redirect(ctx)
				ctx.SkipHandler()
				return nil
			},
			wantHandled: true, wantErr: true, wantErrText: "token exchange failed",
		},
		"written with result failure": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				redirect(ctx)
				ctx.Result = auth.HandleRequestFail(eventFailure, nil)
				return nil
			},
			wantHandled: true, wantErr: true, wantErrIs: eventFailure,
		},
		"written after clearing failure": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Failure = nil
				redirect(ctx)
				return nil
			},
			wantHandled: true, wantErr: true, wantErrText: "token exchange failed",
		},
		"written and handled": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				redirect(ctx)
				ctx.HandleResponse()
				return nil
			},
			wantHandled: true, wantErr: false,
		},
		"not written": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				return nil
			},
			wantHandled: false, wantErr: true, wantErrText: "token exchange failed",
		},
		"not written and skipped": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.SkipHandler()
				return nil
			},
			wantHandled: false, wantErr: false,
		},
		"only informational 1xx": {
			onFailure: func(ctx *authevents.RemoteFailureContext[*RemoteOptions]) error {
				ctx.Response.WriteHeader(http.StatusEarlyHints)
				return nil
			},
			wantHandled: false, wantErr: true, wantErrText: "token exchange failed",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newRemoteFailureTestHandler(tc.onFailure)
			h.request = httptest.NewRequest(http.MethodGet, "http://example.com/signin-ext", nil)
			h.response = httptest.NewRecorder()

			handled, err := h.HandleRequest()

			require.Equal(t, tc.wantHandled, handled, "handled")
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			if tc.wantErrIs != nil {
				require.ErrorIs(t, err, tc.wantErrIs)
			}
			if tc.wantErrText != "" {
				require.True(t, strings.Contains(err.Error(), tc.wantErrText), "error %q lacks %q", err, tc.wantErrText)
			}
		})
	}
}

// TestResponseCommitTracker pins the tracker's commit rules and its
// http.ResponseController compatibility.
func TestResponseCommitTracker(t *testing.T) {
	t.Parallel()

	t.Run("1xx does not commit but 101 does", func(t *testing.T) {
		tr := &responseCommitTracker{ResponseWriter: httptest.NewRecorder()}
		tr.WriteHeader(http.StatusEarlyHints)
		require.False(t, tr.committed)
		tr.WriteHeader(http.StatusSwitchingProtocols)
		require.True(t, tr.committed)
	})
	t.Run("final status commits", func(t *testing.T) {
		tr := &responseCommitTracker{ResponseWriter: httptest.NewRecorder()}
		tr.WriteHeader(http.StatusOK)
		require.True(t, tr.committed)
	})
	t.Run("flush on a non-flushing writer fails and does not commit", func(t *testing.T) {
		tr := &responseCommitTracker{ResponseWriter: nonFlushingWriter{httptest.NewRecorder()}}
		require.Error(t, http.NewResponseController(tr).Flush())
		require.False(t, tr.committed)
	})
	t.Run("write commits", func(t *testing.T) {
		tr := &responseCommitTracker{ResponseWriter: httptest.NewRecorder()}
		_, _ = tr.Write([]byte("x"))
		require.True(t, tr.committed)
	})
	t.Run("flush passes through and commits", func(t *testing.T) {
		rec := httptest.NewRecorder()
		tr := &responseCommitTracker{ResponseWriter: rec}
		require.NoError(t, http.NewResponseController(tr).Flush())
		require.True(t, rec.Flushed)
		require.True(t, tr.committed)
	})
	t.Run("unwrap exposes the underlying writer", func(t *testing.T) {
		rec := httptest.NewRecorder()
		tr := &responseCommitTracker{ResponseWriter: rec}
		require.Same(t, http.ResponseWriter(rec), tr.Unwrap())
	})
}

// nonFlushingWriter hides every optional interface of the wrapped writer,
// Flush included.
type nonFlushingWriter struct {
	http.ResponseWriter
}
