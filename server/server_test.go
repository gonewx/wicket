// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"context"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	config_options "github.com/gonewx/wicket/config/options"
	dynamicschemes "github.com/gonewx/wicket/hosting/dynamic/schemes"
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

// schemesProvider is a stub provider that resolves the scheme provider
// ValidateSchemes reads, and the options, which must not affect its result.
type schemesProvider struct {
	godi.Provider
	options *config_options.WicketOptions
	schemes auth.SchemeProvider
}

func (p schemesProvider) GetService(t reflect.Type) any {
	switch t {
	case reflect.TypeFor[*config_options.WicketOptions]():
		return p.options
	case reflect.TypeFor[auth.SchemeProvider]():
		return p.schemes
	}
	return nil
}

// plainSchemes hides the optional methods of the embedded provider.
type plainSchemes struct {
	auth.SchemeProvider
}

type capturedRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

type captureHandler struct {
	records []capturedRecord
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	h.records = append(h.records, capturedRecord{r.Level, r.Message, attrs})
	return nil
}

func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *captureHandler) WithGroup(string) slog.Handler { return h }

func TestServerValidateSchemes(t *testing.T) {
	t.Parallel()

	const (
		noneMessage         = "No authentication scheme has been set. Configuring a default authentication scheme that is registered is required."
		unregisteredMessage = "The default authentication scheme is configured but not registered. Registering it or configuring a default authentication scheme that is registered is required."
	)

	noneWarn := capturedRecord{slog.LevelWarn, noneMessage, map[string]string{}}
	unregisteredWarn := func(name string) capturedRecord {
		return capturedRecord{slog.LevelWarn, unregisteredMessage, map[string]string{"scheme": name}}
	}
	debug := func(category, name string) capturedRecord {
		return capturedRecord{slog.LevelDebug, "Using as default scheme for " + category, map[string]string{"scheme": name}}
	}
	// allDefaults gives every category its own scheme, so that no category
	// falls back to another one.
	allDefaults := func(edit func(*auth.Options)) auth.Options {
		o := auth.Options{
			DefaultAuthenticateScheme: "authn",
			DefaultSignInScheme:       "signin",
			DefaultSignOutScheme:      "signout",
			DefaultChallengeScheme:    "challenge",
			DefaultForbidScheme:       "forbid",
		}
		if edit != nil {
			edit(&o)
		}
		return o
	}
	allSchemes := []string{"authn", "signin", "signout", "challenge", "forbid"}
	sameDebugs := []capturedRecord{
		debug("authentication", "main"),
		debug("sign-in", "main"),
		debug("sign-out", "main"),
		debug("challenge", "main"),
		debug("forbid", "main"),
	}

	// dynamicWrapper wraps the registry as the container does.
	dynamicWrapper := func(p auth.SchemeProvider) auth.SchemeProvider {
		return dynamicschemes.NewAuthSchemeProvider(
			&wicket.Decorator[auth.SchemeProvider]{Instance: p}, nil, nil, discardLogger())
	}

	cases := map[string]struct {
		options    auth.Options
		registered []string
		cookie     string
		wrap       func(auth.SchemeProvider) auth.SchemeProvider
		want       []capturedRecord
	}{
		"NONE": {
			want: []capturedRecord{noneWarn},
		},
		"UNREGISTERED default scheme": {
			options: auth.Options{DefaultScheme: "missing"},
			want:    []capturedRecord{unregisteredWarn("missing")},
		},
		"UNREGISTERED default authenticate scheme": {
			options:    auth.Options{DefaultScheme: "main", DefaultAuthenticateScheme: "missing"},
			registered: []string{"main"},
			want:       []capturedRecord{unregisteredWarn("missing")},
		},
		"NO_REPORTER": {
			options: auth.Options{DefaultScheme: "missing"},
			wrap:    func(p auth.SchemeProvider) auth.SchemeProvider { return plainSchemes{p} },
			want:    []capturedRecord{noneWarn},
		},
		"UNREGISTERED through the dynamic wrapper": {
			options: auth.Options{DefaultScheme: "missing"},
			wrap:    dynamicWrapper,
			want:    []capturedRecord{unregisteredWarn("missing")},
		},
		"REGISTERED through the dynamic wrapper": {
			options:    auth.Options{DefaultScheme: "main"},
			registered: []string{"main"},
			wrap:       dynamicWrapper,
			want:       sameDebugs,
		},
		"COOKIE_ONLY": {
			cookie: "cookie",
			want:   []capturedRecord{noneWarn},
		},
		"COOKIE_UNREGISTERED": {
			options: auth.Options{DefaultScheme: "missing"},
			cookie:  "cookie",
			want:    []capturedRecord{unregisteredWarn("missing")},
		},
		"COOKIE_REGISTERED": {
			registered: []string{"cookie"},
			cookie:     "cookie",
			want:       []capturedRecord{noneWarn},
		},
		"REGISTERED": {
			options:    auth.Options{DefaultScheme: "main"},
			registered: []string{"main"},
			want:       sameDebugs,
		},
		"REGISTERED with cookie": {
			options:    auth.Options{DefaultScheme: "main"},
			registered: []string{"main"},
			cookie:     "cookie",
			want:       sameDebugs,
		},
		"REGISTERED one scheme per category": {
			options:    allDefaults(nil),
			registered: allSchemes,
			want: []capturedRecord{
				debug("authentication", "authn"),
				debug("sign-in", "signin"),
				debug("sign-out", "signout"),
				debug("challenge", "challenge"),
				debug("forbid", "forbid"),
			},
		},
		"AUTH_ONLY": {
			options:    auth.Options{DefaultAuthenticateScheme: "authn"},
			registered: []string{"authn"},
			want:       []capturedRecord{debug("authentication", "authn")},
		},
		"COOKIE_OTHERS": {
			options:    allDefaults(func(o *auth.Options) { o.DefaultAuthenticateScheme = "missing" }),
			registered: allSchemes,
			cookie:     "cookie",
			want:       []capturedRecord{unregisteredWarn("missing")},
		},
		"PARTIAL sign-in": {
			options:    allDefaults(func(o *auth.Options) { o.DefaultSignInScheme = "missing" }),
			registered: allSchemes,
			want: []capturedRecord{
				debug("authentication", "authn"),
				debug("sign-out", "signout"),
				debug("challenge", "challenge"),
				debug("forbid", "forbid"),
			},
		},
		"PARTIAL sign-out": {
			options:    allDefaults(func(o *auth.Options) { o.DefaultSignOutScheme = "missing" }),
			registered: allSchemes,
			want: []capturedRecord{
				debug("authentication", "authn"),
				debug("sign-in", "signin"),
				debug("challenge", "challenge"),
				debug("forbid", "forbid"),
			},
		},
		"PARTIAL challenge": {
			options:    allDefaults(func(o *auth.Options) { o.DefaultChallengeScheme = "missing" }),
			registered: allSchemes,
			want: []capturedRecord{
				debug("authentication", "authn"),
				debug("sign-in", "signin"),
				debug("sign-out", "signout"),
				debug("forbid", "forbid"),
			},
		},
		"PARTIAL forbid": {
			options:    allDefaults(func(o *auth.Options) { o.DefaultForbidScheme = "missing" }),
			registered: allSchemes,
			want: []capturedRecord{
				debug("authentication", "authn"),
				debug("sign-in", "signin"),
				debug("sign-out", "signout"),
				debug("challenge", "challenge"),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var schemes auth.SchemeProvider = authcore.NewSchemeProvider(&tc.options)
			for _, scheme := range tc.registered {
				require.NoError(t, schemes.AddScheme(&auth.Scheme{Name: scheme}))
			}
			if tc.wrap != nil {
				schemes = tc.wrap(schemes)
			}
			opts := &config_options.WicketOptions{
				Authentication: &config_options.AuthenticationOptions{
					CookieAuthenticationScheme: tc.cookie,
				},
			}

			handler := &captureHandler{}
			s := &Server{
				Logger:   discardLogger(),
				provider: schemesProvider{options: opts, schemes: schemes},
			}

			require.NotPanics(t, func() {
				require.NoError(t, s.ValidateSchemes(slog.New(handler)))
			})
			require.Equal(t, tc.want, handler.records)
		})
	}
}
