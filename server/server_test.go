// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestServerTestService(t *testing.T) {
	t.Parallel()

	sentinel := struct{ name string }{name: "present"}

	cases := map[string]struct {
		resolve     serviceResolver
		message     string
		doThrow     bool
		wantPanic   bool
		wantPanicAs string
		wantReturn  any
	}{
		"panics with the provided message when a required service is missing": {
			resolve:     func(godi.Provider) any { return nil },
			message:     "missing service",
			doThrow:     true,
			wantPanic:   true,
			wantPanicAs: "missing service",
		},
		"panics with the default message when the message is empty": {
			resolve:     func(godi.Provider) any { return nil },
			message:     "",
			doThrow:     true,
			wantPanic:   true,
			wantPanicAs: "Required service is not registered. Aborting startup",
		},
		"returns nil without panic when throwing is disabled": {
			resolve:    func(godi.Provider) any { return nil },
			message:    "missing service",
			doThrow:    false,
			wantReturn: nil,
		},
		"returns the resolved service unchanged when present": {
			resolve:    func(godi.Provider) any { return sentinel },
			message:    "missing service",
			doThrow:    true,
			wantReturn: sentinel,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := &Server{Logger: discardLogger()}

			if tc.wantPanic {
				require.PanicsWithValue(t, tc.wantPanicAs, func() {
					s.TestService(nil, tc.resolve, discardLogger(), tc.message, tc.doThrow)
				})
				return
			}

			got := s.TestService(nil, tc.resolve, discardLogger(), tc.message, tc.doThrow)
			require.Equal(t, tc.wantReturn, got)
		})
	}
}

// loggerProvider is a stub provider that resolves only *slog.Logger, to
// logger when it is non-nil.
type loggerProvider struct {
	godi.Provider
	logger *slog.Logger
}

func (p loggerProvider) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[*slog.Logger]() && p.logger != nil {
		return p.logger
	}
	return nil
}

func TestDefaultServerLogger(t *testing.T) {
	t.Parallel()

	containerLogger := discardLogger()
	explicitLogger := discardLogger()

	t.Run("container logger", func(t *testing.T) {
		t.Parallel()
		s, err := DefaultServer(loggerProvider{logger: containerLogger})
		require.NoError(t, err)
		require.Same(t, containerLogger, s.Logger)
	})
	t.Run("default logger when the provider has none", func(t *testing.T) {
		t.Parallel()
		s, err := DefaultServer(loggerProvider{})
		require.NoError(t, err)
		require.NotNil(t, s.Logger)
		require.IsType(t, &slog.JSONHandler{}, s.Logger.Handler())
	})
	t.Run("WithLogger takes precedence", func(t *testing.T) {
		t.Parallel()
		s, err := DefaultServer(loggerProvider{logger: containerLogger}, WithLogger(explicitLogger))
		require.NoError(t, err)
		require.Same(t, explicitLogger, s.Logger)
	})
}
