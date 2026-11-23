// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/replay"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

// challengeCounters counts the events a challenge or forbid run raised.
type challengeCounters struct {
	received   int
	challenges int
	forbidden  int
	failed     int
	lastError  error
}

// countingEvents returns events counting every raise; challenge and forbid,
// when not nil, run after the count.
func countingEvents(counters *challengeCounters, challenge func(*jwt.ChallengeContext) error, forbid func(*jwt.ForbiddenContext) error) *jwt.Events {
	events := jwt.NewEvents()
	events.OnMessageReceived = func(*jwt.MessageReceivedContext) error {
		counters.received++
		return nil
	}
	events.OnAuthenticationFailed = func(*jwt.FailedContext) error {
		counters.failed++
		return nil
	}
	events.OnChallenge = func(ctx *jwt.ChallengeContext) error {
		counters.challenges++
		counters.lastError = ctx.Error
		if challenge != nil {
			return challenge(ctx)
		}
		return nil
	}
	events.OnForbidden = func(ctx *jwt.ForbiddenContext) error {
		counters.forbidden++
		if forbid != nil {
			return forbid(ctx)
		}
		return nil
	}
	return events
}

// bearerHandler builds a handler bound to one request carrying authHeader.
func bearerHandler(t *testing.T, opts *jwt.Options, authHeader string, logger *slog.Logger) (*jwt.Handler, *httptest.ResponseRecorder) {
	t.Helper()
	if logger == nil {
		logger = discardLogger()
	}
	request := httptest.NewRequest(http.MethodGet, "/api", nil)
	if authHeader != "" {
		request.Header.Set("Authorization", authHeader)
	}
	response := httptest.NewRecorder()
	handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, logger, svcimpl.SystemClock{})
	require.NoError(t, handler.Initialize(request, response, auth.NewScheme(jwt.AuthenticationScheme, "handler")))
	return handler, response
}

// challengeOnce challenges a request carrying authHeader.
func challengeOnce(t *testing.T, opts *jwt.Options, authHeader string) *httptest.ResponseRecorder {
	t.Helper()
	handler, response := bearerHandler(t, opts, authHeader, nil)
	require.NoError(t, handler.Challenge(nil))
	return response
}

// countingWriter counts the WriteHeader calls reaching a recorder, which
// itself ignores every call after the first.
type countingWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *countingWriter) WriteHeader(code int) {
	w.writes++
	w.ResponseRecorder.WriteHeader(code)
}

// respondOnce challenges (or forbids) a request carrying authHeader and
// reports the response with the number of WriteHeader calls.
func respondOnce(t *testing.T, opts *jwt.Options, authHeader string, forbid bool) *countingWriter {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/api", nil)
	if authHeader != "" {
		request.Header.Set("Authorization", authHeader)
	}
	w := &countingWriter{ResponseRecorder: httptest.NewRecorder()}
	handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, discardLogger(), svcimpl.SystemClock{})
	require.NoError(t, handler.Initialize(request, w, auth.NewScheme(jwt.AuthenticationScheme, "handler")))
	if forbid {
		require.NoError(t, handler.Forbid(nil))
	} else {
		require.NoError(t, handler.Challenge(nil))
	}
	return w
}

// forbidOnce forbids a request carrying authHeader.
func forbidOnce(t *testing.T, opts *jwt.Options, authHeader string) *httptest.ResponseRecorder {
	t.Helper()
	handler, response := bearerHandler(t, opts, authHeader, nil)
	require.NoError(t, handler.Forbid(nil))
	return response
}

func requireNothingWritten(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	// An untouched recorder keeps its initial 200, no header and no body.
	require.Equal(t, http.StatusOK, response.Code)
	require.Empty(t, response.Header())
	require.Zero(t, response.Body.Len())
}

func TestNewOptionsIncludesErrorDetails(t *testing.T) {
	t.Parallel()
	opts := jwt.NewOptions()
	require.True(t, opts.IncludeErrorDetails)
	require.False(t, opts.IncludeBearerChallenge)
	require.Empty(t, opts.Challenge)
	require.False(t, opts.TokenValidationParameters.RequireExpirationTime)
}

// TestBearerChallengeDefault pins the default challenge: the bare 401 of the
// baseline, the event raised once without an error and no authentication.
func TestBearerChallengeDefault(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	expired := signToken(t, key, func(tok jwxjwt.Token) {
		_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour))
	})
	for name, header := range map[string]string{"no token": "", "expired token": "Bearer " + expired} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			opts := newTestOptions(t, keySet(t, key), nil)
			opts.SetEvents(countingEvents(&counters, nil, nil))

			response := challengeOnce(t, opts, header)

			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Empty(t, response.Header())
			require.Zero(t, response.Body.Len())
			require.Equal(t, 1, counters.challenges)
			require.NoError(t, counters.lastError)
			require.Zero(t, counters.received, "the default challenge must not authenticate")
		})
	}
}

// TestBearerChallengeHeader covers the RFC 6750 challenge of
// IncludeBearerChallenge.
func TestBearerChallengeHeader(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	wrongKey := newSigningKey(t, strings.Repeat("b", 128), testKid)
	expired := "Bearer " + signToken(t, key, func(tok jwxjwt.Token) {
		_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour))
	})

	tests := map[string]struct {
		header    string
		configure func(*jwt.Options)
		want      string
		received  int
	}{
		"no token": {
			want: "Bearer", received: 1,
		},
		"expired": {
			header: expired, received: 1,
			want: `Bearer error="invalid_token", error_description="The token expired"`,
		},
		"not yet valid": {
			header: "Bearer " + signToken(t, key, func(tok jwxjwt.Token) {
				_ = tok.Set(jwxjwt.NotBeforeKey, time.Now().Add(time.Hour))
			}),
			received: 1,
			want:     `Bearer error="invalid_token", error_description="The token is not valid yet"`,
		},
		"wrong issuer": {
			header:   "Bearer " + signToken(t, key, func(tok jwxjwt.Token) { _ = tok.Set(jwxjwt.IssuerKey, "other") }),
			received: 1,
			want:     `Bearer error="invalid_token", error_description="The token issuer is invalid"`,
		},
		"wrong audience": {
			header:   "Bearer " + signToken(t, key, func(tok jwxjwt.Token) { _ = tok.Set(jwxjwt.AudienceKey, "other") }),
			received: 1,
			want:     `Bearer error="invalid_token", error_description="The token audience is invalid"`,
		},
		"no exp required": {
			header: "Bearer " + signToken(t, key, func(tok jwxjwt.Token) { _ = tok.Remove(jwxjwt.ExpirationKey) }),
			configure: func(o *jwt.Options) {
				o.TokenValidationParameters.RequireExpirationTime = true
			},
			received: 1,
			want:     `Bearer error="invalid_token", error_description="The token has no expiration time"`,
		},
		"unmapped failure keeps the validator text out": {
			header:   "Bearer " + signToken(t, wrongKey, nil),
			received: 1,
			want:     `Bearer error="invalid_token"`,
		},
		"details off": {
			header:    expired,
			configure: func(o *jwt.Options) { o.IncludeErrorDetails = false },
			want:      "Bearer",
		},
		"custom scheme with parameters": {
			header:    expired,
			configure: func(o *jwt.Options) { o.Challenge = `Bearer realm="api"` },
			received:  1,
			want:      `Bearer realm="api", error="invalid_token", error_description="The token expired"`,
		},
		"custom scheme without a token": {
			configure: func(o *jwt.Options) { o.Challenge = `  Bearer realm="api" ` },
			received:  1,
			want:      `Bearer realm="api"`,
		},
		"white space challenge": {
			header:    expired,
			configure: func(o *jwt.Options) { o.Challenge = "   " },
			received:  1,
			want:      `Bearer error="invalid_token", error_description="The token expired"`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.IncludeBearerChallenge = true
				o.IncludeErrorDetails = true
			})
			if tc.configure != nil {
				tc.configure(opts)
			}
			opts.SetEvents(countingEvents(&counters, nil, nil))

			response := challengeOnce(t, opts, tc.header)

			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Equal(t, []string{tc.want}, response.Header().Values("WWW-Authenticate"))
			require.Empty(t, response.Header().Values("Cache-Control"))
			require.Empty(t, response.Header().Values("Pragma"))
			require.Equal(t, 1, counters.challenges)
			require.Equal(t, tc.received, counters.received)
		})
	}
}

// TestBearerChallengeConsultedOutcomes covers the bearer challenge after an
// authentication error raised by an event, and after a success.
func TestBearerChallengeConsultedOutcomes(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	t.Run("authentication error", func(t *testing.T) {
		t.Parallel()
		var counters challengeCounters
		opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
			o.IncludeBearerChallenge = true
			o.IncludeErrorDetails = true
		})
		events := countingEvents(&counters, nil, nil)
		events.OnAuthenticationFailed = func(*jwt.FailedContext) error { return errors.New("secret") }
		opts.SetEvents(events)

		response := challengeOnce(t, opts, "Bearer "+signToken(t, key, func(tok jwxjwt.Token) {
			_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour))
		}))

		require.Equal(t, http.StatusUnauthorized, response.Code)
		require.Equal(t, 1, counters.challenges)
		require.Error(t, counters.lastError)
		got := response.Header().Values("WWW-Authenticate")
		require.Equal(t, []string{`Bearer error="invalid_token"`}, got)
		require.NotContains(t, got[0], "secret")
	})
	t.Run("valid token", func(t *testing.T) {
		t.Parallel()
		var counters challengeCounters
		opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) { o.IncludeBearerChallenge = true })
		opts.SetEvents(countingEvents(&counters, nil, nil))

		response := challengeOnce(t, opts, "Bearer "+signToken(t, key, nil))

		require.Equal(t, http.StatusUnauthorized, response.Code)
		require.Equal(t, []string{"Bearer"}, response.Header().Values("WWW-Authenticate"))
		require.Equal(t, 1, counters.challenges)
		require.Equal(t, 1, counters.received)
		require.NoError(t, counters.lastError)
	})
}

// TestBearerChallengeEventDescription covers the description fields the
// OnChallenge event sets: kept when well formed, dropped otherwise.
func TestBearerChallengeEventDescription(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	expired := "Bearer " + signToken(t, key, func(tok jwxjwt.Token) {
		_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour))
	})
	tests := map[string]struct {
		header      string
		description string
		uri         string
		details     bool
		want        string
	}{
		"replaced": {
			header: expired, details: true, description: "Use a fresh token", uri: "https://docs.example/errors#token",
			want: `Bearer error="invalid_token", error_description="Use a fresh token", error_uri="https://docs.example/errors#token"`,
		},
		"cleared": {
			header: expired, details: true,
			want: `Bearer error="invalid_token"`,
		},
		"quote dropped": {
			header: expired, details: true, description: `say "hi"`, uri: "https://docs.example/a\\b",
			want: `Bearer error="invalid_token"`,
		},
		"control character dropped": {
			header: expired, details: true, description: "line\r\nInjected: yes", uri: "https://docs.example/ok",
			want: `Bearer error="invalid_token", error_uri="https://docs.example/ok"`,
		},
		"non ASCII dropped": {
			header: expired, details: true, description: "令牌过期",
			want: `Bearer error="invalid_token"`,
		},
		// Fields the event sets are sent only along with error.
		"no token": {
			details: true, description: "Sign in first", uri: "https://docs.example/ok",
			want: `Bearer`,
		},
		"details off": {
			header: expired, description: "Sign in first", uri: "https://docs.example/ok",
			want: `Bearer`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			var seen string
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.IncludeBearerChallenge = true
				o.IncludeErrorDetails = tc.details
			})
			opts.SetEvents(countingEvents(&counters, func(ctx *jwt.ChallengeContext) error {
				seen = ctx.ErrorDescription
				ctx.ErrorDescription = tc.description
				ctx.ErrorUri = tc.uri
				return nil
			}, nil))

			response := challengeOnce(t, opts, tc.header)

			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Equal(t, []string{tc.want}, response.Header().Values("WWW-Authenticate"))
			if tc.header != "" && tc.details {
				require.Equal(t, "The token expired", seen, "the description is filled before the event")
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

// TestBearerEventsHandleResponse covers OnChallenge and OnForbidden handing
// the response to the application, with and without DPoP validation.
func TestBearerEventsHandleResponse(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*testing.T, *jwt.Options){
		"default": func(*testing.T, *jwt.Options) {},
		"bearer challenge": func(_ *testing.T, o *jwt.Options) {
			o.IncludeBearerChallenge = true
		},
		"dpop": func(t *testing.T, o *jwt.Options) { o.DPoP = newBareDPoPValidation(t) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			teapot := func(w http.ResponseWriter) {
				w.Header().Set("X-App", "yes")
				w.WriteHeader(http.StatusTeapot)
			}
			var counters challengeCounters
			opts := newTestOptions(t, nil, nil)
			configure(t, opts)
			opts.SetEvents(countingEvents(&counters, func(ctx *jwt.ChallengeContext) error {
				teapot(ctx.Response)
				ctx.HandleResponse()
				return nil
			}, func(ctx *jwt.ForbiddenContext) error {
				teapot(ctx.Response)
				ctx.HandleResponse()
				require.True(t, ctx.Handled)
				return nil
			}))

			for _, forbid := range []bool{false, true} {
				response := respondOnce(t, opts, "Bearer not-a-jwt", forbid)
				require.Equal(t, http.StatusTeapot, response.Code)
				require.Equal(t, 1, response.writes, "the handler wrote after the event handled the response")
				require.Equal(t, http.Header{"X-App": {"yes"}}, response.Header())
			}
			require.Equal(t, 1, counters.challenges)
			require.Equal(t, 1, counters.forbidden)
		})
	}
}

// TestBearerEventErrorsKeepTheDefaultResponse covers an event returning an
// error: the default response is still written and only the error type is
// logged.
func TestBearerEventErrorsKeepTheDefaultResponse(t *testing.T) {
	t.Parallel()

	for name, includeChallenge := range map[string]bool{"default": false, "bearer challenge": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			secret := errors.New("secret application detail")
			var counters challengeCounters
			opts := newTestOptions(t, nil, func(o *jwt.Options) { o.IncludeBearerChallenge = includeChallenge })
			opts.SetEvents(countingEvents(&counters, func(ctx *jwt.ChallengeContext) error {
				ctx.HandleResponse()
				return secret
			}, func(ctx *jwt.ForbiddenContext) error {
				ctx.HandleResponse()
				return secret
			}))

			handler, challenged := bearerHandler(t, opts, "", logger)
			require.NoError(t, handler.Challenge(nil))
			require.Equal(t, http.StatusUnauthorized, challenged.Code)
			if includeChallenge {
				require.Equal(t, []string{"Bearer"}, challenged.Header().Values("WWW-Authenticate"))
			} else {
				require.Empty(t, challenged.Header())
			}

			handler, forbidden := bearerHandler(t, opts, "", logger)
			require.NoError(t, handler.Forbid(nil))
			require.Equal(t, http.StatusForbidden, forbidden.Code)
			require.Empty(t, forbidden.Header())

			require.Equal(t, 2, strings.Count(logs.String(), "level=WARN"))
			require.Contains(t, logs.String(), "error_type=*errors.errorString")
			require.NotContains(t, logs.String(), "secret application detail")
		})
	}
}

// newBareDPoPValidation returns a DPoP validation in the iat mode.
func newBareDPoPValidation(t *testing.T) *jwt.DPoPValidation {
	t.Helper()
	validation, err := jwt.NewDPoPValidation(jwt.DPoPValidationConfig{
		Options:  dpop.Options{},
		Registry: replay.NewMemoryRegistry(),
	})
	require.NoError(t, err)
	return validation
}

// TestDPoPChallengeRaisesTheEvent covers OnChallenge while DPoP validation
// is on: raised once after the authentication, the DPoP answer unchanged
// whatever the event does to the description fields.
func TestDPoPChallengeRaisesTheEvent(t *testing.T) {
	t.Parallel()

	for name, header := range map[string]string{"no token": "", "refused token": "Bearer not-a-jwt"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validation := newBareDPoPValidation(t)
			baselineOpts := newTestOptions(t, nil, func(o *jwt.Options) { o.DPoP = validation })
			baselineOpts.SetEvents(&jwt.Events{})
			baseline := challengeOnce(t, baselineOpts, header)
			require.Equal(t, http.StatusUnauthorized, baseline.Code)
			require.NotEmpty(t, baseline.Header().Values("WWW-Authenticate"))

			var counters challengeCounters
			opts := newTestOptions(t, nil, func(o *jwt.Options) {
				o.DPoP = validation
				o.IncludeBearerChallenge = true
				o.Challenge = `Bearer realm="api"`
			})
			opts.SetEvents(countingEvents(&counters, func(ctx *jwt.ChallengeContext) error {
				ctx.ErrorDescription = "ignored"
				ctx.ErrorUri = "https://docs.example/ignored"
				return nil
			}, nil))
			response := challengeOnce(t, opts, header)

			require.Equal(t, baseline.Code, response.Code)
			require.Equal(t, baseline.Header(), response.Header())
			require.Equal(t, baseline.Body.String(), response.Body.String())
			require.Equal(t, 1, counters.challenges)
			require.Equal(t, 1, counters.received)
			if header == "" {
				require.NoError(t, counters.lastError)
			} else {
				require.Error(t, counters.lastError)
			}
		})
	}
}

// TestForbiddenRaisesTheEvent covers OnForbidden in every configuration.
func TestForbiddenRaisesTheEvent(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*testing.T, *jwt.Options){
		"default": func(*testing.T, *jwt.Options) {},
		"bearer challenge": func(_ *testing.T, o *jwt.Options) {
			o.IncludeBearerChallenge = true
			o.RejectDPoPBoundBearerTokens = true
		},
		"dpop": func(t *testing.T, o *jwt.Options) { o.DPoP = newBareDPoPValidation(t) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			opts := newTestOptions(t, nil, nil)
			configure(t, opts)
			opts.SetEvents(countingEvents(&counters, nil, nil))

			response := forbidOnce(t, opts, "Bearer not-a-jwt")

			require.Equal(t, http.StatusForbidden, response.Code)
			require.Empty(t, response.Header())
			require.Equal(t, 1, counters.forbidden)
			require.Zero(t, counters.challenges)
		})
	}
}

// TestRejectDPoPBoundBearerTokensChallengeEvent covers the binding refusal
// with the OnChallenge event: the existing answer when not handled, nothing
// written when handled.
func TestRejectDPoPBoundBearerTokensChallengeEvent(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	bound := "Bearer " + signToken(t, key, func(tok jwxjwt.Token) {
		_ = tok.Set("cnf", map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"})
	})
	for _, includeChallenge := range []bool{false, true} {
		for _, handled := range []bool{false, true} {
			t.Run(map[bool]string{false: "default", true: "bearer challenge"}[includeChallenge]+map[bool]string{false: "", true: " handled"}[handled], func(t *testing.T) {
				t.Parallel()
				var counters challengeCounters
				opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
					o.RejectDPoPBoundBearerTokens = true
					o.IncludeBearerChallenge = includeChallenge
				})
				opts.SetEvents(countingEvents(&counters, func(ctx *jwt.ChallengeContext) error {
					if handled {
						ctx.HandleResponse()
					}
					return nil
				}, nil))

				response := challengeOnce(t, opts, bound)

				require.Equal(t, 1, counters.challenges)
				require.ErrorIs(t, counters.lastError, jwt.ErrDPoPTokenBinding)
				if handled {
					requireNothingWritten(t, response)
					return
				}
				require.Equal(t, http.StatusUnauthorized, response.Code)
				require.Equal(t, []string{`Bearer realm="wicket", error="invalid_token"`}, response.Header().Values("WWW-Authenticate"))
				require.Equal(t, []string{"no-store", "no-cache", "max-age=0"}, response.Header().Values("Cache-Control"))
				require.Equal(t, []string{"no-cache"}, response.Header().Values("Pragma"))
			})
		}
	}
}

// TestEmptyEventsLiteral covers an Events literal without callbacks on the
// authentication, challenge and forbid paths.
func TestEmptyEventsLiteral(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	for name, configure := range map[string]func(*testing.T, *jwt.Options){
		"default":          func(*testing.T, *jwt.Options) {},
		"bearer challenge": func(_ *testing.T, o *jwt.Options) { o.IncludeBearerChallenge = true },
		"dpop":             func(t *testing.T, o *jwt.Options) { o.DPoP = newBareDPoPValidation(t) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, key), nil)
			configure(t, opts)
			opts.SetEvents(&jwt.Events{})

			result, err := authenticate(t, opts, "Bearer "+signToken(t, key, nil))
			require.NoError(t, err)
			require.True(t, result.Succeeded())

			failed, err := authenticate(t, opts, "Bearer "+signToken(t, key, func(tok jwxjwt.Token) {
				_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-time.Hour))
			}))
			require.NoError(t, err)
			require.Error(t, failed.Failure)

			require.Equal(t, http.StatusUnauthorized, challengeOnce(t, opts, "").Code)
			require.Equal(t, http.StatusForbidden, forbidOnce(t, opts, "").Code)
		})
	}
}

// TestRequireExpirationTime covers DW-400.
func TestRequireExpirationTime(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	noExp := "Bearer " + signToken(t, key, func(tok jwxjwt.Token) { _ = tok.Remove(jwxjwt.ExpirationKey) })
	withExp := "Bearer " + signToken(t, key, nil)

	tests := map[string]struct {
		require   bool
		lifetime  bool
		header    string
		validator jwt.SecurityTokenValidator
		wantFail  bool
	}{
		"required, lifetime validated":     {require: true, lifetime: true, header: noExp, wantFail: true},
		"required, lifetime not validated": {require: true, lifetime: false, header: noExp, wantFail: true},
		"required, exp present":            {require: true, lifetime: true, header: withExp},
		"not required":                     {lifetime: true, header: noExp},
		"not required, lifetime off":       {header: noExp},
		"custom validator required":        {require: true, header: "Bearer x", validator: zeroLifetimeValidator{}, wantFail: true},
		"custom validator not required":    {header: "Bearer x", validator: zeroLifetimeValidator{}},
		"custom validator with expiry":     {require: true, header: "Bearer x", validator: plainValidator{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.TokenValidationParameters.RequireExpirationTime = tc.require
				o.TokenValidationParameters.ValidateLifetime = tc.lifetime
				if tc.validator != nil {
					o.SecurityTokenValidators = []jwt.SecurityTokenValidator{tc.validator}
				}
			})
			opts.SetEvents(countingEvents(&counters, nil, nil))

			result, err := authenticate(t, opts, tc.header)
			require.NoError(t, err)
			if !tc.wantFail {
				require.True(t, result.Succeeded(), "failure: %v", result.Failure)
				require.Zero(t, counters.failed)
				return
			}
			require.False(t, result.Succeeded())
			require.ErrorIs(t, result.Failure, jwt.ErrTokenExpirationRequired)
			require.Equal(t, 1, counters.failed)
		})
	}
}

// nilTokenLifetime is a SecurityToken with value receivers, so a nil
// pointer to it panics when read.
type nilTokenLifetime struct{ at time.Time }

func (t nilTokenLifetime) ValidTo() time.Time   { return t.at }
func (t nilTokenLifetime) ValidFrom() time.Time { return t.at }

// principalWithoutTokenValidator returns a principal, the given token and no
// error.
type principalWithoutTokenValidator struct{ token jwt.SecurityToken }

func (principalWithoutTokenValidator) CanReadToken(string) bool { return true }
func (v principalWithoutTokenValidator) ValidateToken(string, *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	identity := claims.NewClaimsIdentity(claims.WithAuthenticationType(jwt.AuthenticationScheme))
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity)), v.token, nil
}

// TestValidatorWithoutSecurityToken covers DW-401: a principal without a
// SecurityToken fails that validator instead of panicking.
func TestValidatorWithoutSecurityToken(t *testing.T) {
	t.Parallel()

	for name, token := range map[string]jwt.SecurityToken{
		"nil":       nil,
		"typed nil": (*nilTokenLifetime)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var counters challengeCounters
			opts := newTestOptions(t, nil, func(o *jwt.Options) {
				o.SecurityTokenValidators = []jwt.SecurityTokenValidator{principalWithoutTokenValidator{token: token}}
			})
			opts.SetEvents(countingEvents(&counters, nil, nil))

			result, err := authenticate(t, opts, "Bearer anything")
			require.NoError(t, err)
			require.False(t, result.Succeeded())
			require.ErrorIs(t, result.Failure, jwt.ErrMissingSecurityToken)
			require.Equal(t, 1, counters.failed)
		})
		t.Run(name+" then a working validator", func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, nil, func(o *jwt.Options) {
				o.SecurityTokenValidators = []jwt.SecurityTokenValidator{
					principalWithoutTokenValidator{token: token},
					plainValidator{},
				}
			})
			result, err := authenticate(t, opts, "Bearer anything")
			require.NoError(t, err)
			require.True(t, result.Succeeded())
		})
	}
}
