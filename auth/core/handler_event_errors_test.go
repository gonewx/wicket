// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// verbErrorOverride is an auth.HandlerOverride whose HandleChallenge and
// HandleForbidden return err.
type verbErrorOverride struct {
	err error
}

func (verbErrorOverride) InitializeHandler() error                  { return nil }
func (verbErrorOverride) HandleAuthenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (o verbErrorOverride) HandleChallenge(*auth.Properties) error  { return o.err }
func (o verbErrorOverride) HandleForbidden(*auth.Properties) error  { return o.err }
func (verbErrorOverride) CreateEvents() any                         { return nil }

// verbErrorHandler is a Handler whose Initialize injects the request, response
// and scheme white-box, so the service drives the real Challenge and Forbid.
type verbErrorHandler struct {
	*Handler[*RemoteOptions]
}

func (h *verbErrorHandler) Initialize(r *http.Request, w http.ResponseWriter, scheme *auth.Scheme) error {
	h.request = r
	h.response = w
	h.Scheme = scheme
	return nil
}

// TestServiceChallengeForbidReturnOverrideErrors verifies that an error from
// the HandleChallenge / HandleForbidden override is returned by
// Service.Challenge / Service.Forbid, before the "was challenged/forbidden"
// debug log, while a nil error keeps the previous behaviour.
func TestServiceChallengeForbidReturnOverrideErrors(t *testing.T) {
	t.Parallel()

	errOverride := errors.New("override failed")
	type verb struct {
		call    func(*Service, *http.Request, http.ResponseWriter) error
		debugOK string
	}
	verbs := map[string]verb{
		"challenge": {
			call: func(s *Service, r *http.Request, w http.ResponseWriter) error {
				return s.Challenge(r, w, "scheme", auth.NewProperties())
			},
			debugOK: "auth.Scheme was challenged.",
		},
		"forbid": {
			call: func(s *Service, r *http.Request, w http.ResponseWriter) error {
				return s.Forbid(r, w, "scheme", auth.NewProperties())
			},
			debugOK: "auth.Scheme was forbidden.",
		},
	}
	for verbName, v := range verbs {
		for caseName, overrideErr := range map[string]error{"override error": errOverride, "no error": nil} {
			t.Run(verbName+"/"+caseName, func(t *testing.T) {
				t.Parallel()

				var logs bytes.Buffer
				schemes := NewSchemeProvider(auth.NewOptions())
				require.NoError(t, schemes.AddScheme(auth.NewScheme("scheme", "handler")))
				provider := newKeyedProvider()
				provider.factories["scheme"] = func() auth.Handler {
					return &verbErrorHandler{Handler: &Handler[*RemoteOptions]{
						HandlerOverride: verbErrorOverride{err: overrideErr},
						Options:         NewRemoteOptions(),
						Clock:           common.NewMockSystemClock(),
						Logger:          slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
					}}
				}
				service := NewService(schemes, NewHandlerProvider(schemes, provider))

				err := v.call(service, httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder())

				if overrideErr == nil {
					require.NoError(t, err)
					require.Contains(t, logs.String(), v.debugOK)
					return
				}
				require.ErrorIs(t, err, errOverride)
				require.NotContains(t, logs.String(), v.debugOK, "debug log must not follow a failed override")
			})
		}
	}
}
