// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	svcimpl "github.com/gonewx/wicket/services/impl"
	"github.com/stretchr/testify/require"
)

// The bearer contract is exercised end-to-end: a token is signed in-test with a
// symmetric HS256 key, the JWT scheme is assembled by hand around the seam-native
// handler, and the request is driven through core.Middleware so the authentication
// result is observed the way a downstream handler sees it — through
// core.ResultFromContext. Tokens are signed directly with jwx/v2 because
// tokens/jwt carries no issuance helper; the same symmetric key is loaded into a
// jwk.Set for TokenValidationParameters.Keys.

const (
	testIssuer   = "issuer.contoso.com"
	testAudience = "audience.contoso.com"
	testSubject  = "Bob"
	testKid      = "test-key"
)

// newSigningKey returns a symmetric HS256 jwk carrying a fixed key id. The raw
// material is a fixed 128-byte block so signing and verification are fully
// deterministic.
func newSigningKey(t *testing.T, raw string, kid string) jwk.Key {
	t.Helper()
	key, err := jwk.Import([]byte(raw))
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, kid))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.HS256()))
	return key
}

// keySet wraps a single key in a jwk.Set for TokenValidationParameters.Keys.
func keySet(t *testing.T, keys ...jwk.Key) jwk.Set {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, set.AddKey(k))
	}
	return set
}

// signToken builds a bearer token with the standard issuer/audience/subject and
// a +30m expiry, letting a mutator override individual claims before signing.
func signToken(t *testing.T, key jwk.Key, mutate func(jwxjwt.Token)) string {
	t.Helper()
	tok := jwxjwt.New()
	require.NoError(t, tok.Set(jwxjwt.IssuerKey, testIssuer))
	require.NoError(t, tok.Set(jwxjwt.AudienceKey, testAudience))
	require.NoError(t, tok.Set(jwxjwt.ExpirationKey, time.Now().Add(30*time.Minute)))
	require.NoError(t, tok.Set(claims.NameIdentifier, testSubject))
	if mutate != nil {
		mutate(tok)
	}
	signed, err := jwxjwt.Sign(tok, jwxjwt.WithKey(jwa.HS256(), key))
	require.NoError(t, err)
	return string(signed)
}

// newTestOptions produces JWT options whose validation parameters expect the
// standard issuer/audience and verify against the supplied key set.
func newTestOptions(t *testing.T, verifyKeys jwk.Set, configure func(*jwt.Options)) *jwt.Options {
	t.Helper()
	opts := jwt.NewOptions()
	opts.TokenValidationParameters = &jwt.TokenValidationParameters{
		ValidIssuer:         testIssuer,
		ValidAudience:       testAudience,
		Keys:                verifyKeys,
		RequireSignedTokens: true,
		ValidateLifetime:    true,
	}
	if configure != nil {
		configure(opts)
	}
	return opts
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// staticOptionsMonitor hands the handler a fixed options instance keyed by
// scheme, standing in for the runtime OptionsMonitor.
type staticOptionsMonitor struct {
	opts *jwt.Options
}

func (m staticOptionsMonitor) CurrentValue() (*jwt.Options, error) { return m.opts, nil }
func (m staticOptionsMonitor) Get(string) (*jwt.Options, error)    { return m.opts, nil }

var _ optspkg.OptionsMonitor[*jwt.Options] = staticOptionsMonitor{}

// keyedProvider is a godi.Scope double that resolves auth.Handler by scheme name
// and exposes the unkeyed HandlerProvider the middleware reads from the scope.
type keyedProvider struct {
	factories map[string]func() auth.Handler
	services  map[reflect.Type]any
}

func newKeyedProvider() *keyedProvider {
	return &keyedProvider{
		factories: map[string]func() auth.Handler{},
		services:  map[reflect.Type]any{},
	}
}

func (p *keyedProvider) GetService(t reflect.Type) any { return p.services[t] }

func (p *keyedProvider) IsService(t reflect.Type) bool {
	_, ok := p.services[t]
	return ok
}

func (p *keyedProvider) IsKeyedService(t reflect.Type, key any) bool {
	if key == nil {
		return p.IsService(t)
	}
	if t == reflect.TypeFor[auth.Handler]() {
		name, ok := key.(string)
		if !ok {
			return false
		}
		_, ok = p.factories[name]
		return ok
	}
	return false
}

func (p *keyedProvider) GetKeyedService(t reflect.Type, key any) any {
	if key == nil {
		return p.GetService(t)
	}
	if t == reflect.TypeFor[auth.Handler]() {
		name, ok := key.(string)
		if !ok {
			return nil
		}
		if factory, ok := p.factories[name]; ok {
			return factory()
		}
	}
	return nil
}

func (p *keyedProvider) GetKeyedServices(reflect.Type, any) []any { return nil }
func (p *keyedProvider) CreateScope() godi.Scope                  { return p }
func (p *keyedProvider) Close() error                             { return nil }

// serve assembles the JWT scheme around the seam-native handler and drives one
// request through core.Middleware, returning the recorder after the downstream
// handler has run.
func serve(t *testing.T, opts *jwt.Options, authHeader string, downstream http.Handler) *httptest.ResponseRecorder {
	t.Helper()

	authOptions := auth.NewOptions()
	authOptions.DefaultAuthenticateScheme = jwt.AuthenticationScheme
	schemes := core.NewSchemeProvider(authOptions)
	require.NoError(t, schemes.AddScheme(auth.NewScheme(jwt.AuthenticationScheme, "handler")))

	provider := newKeyedProvider()
	monitor := staticOptionsMonitor{opts: opts}
	provider.factories[jwt.AuthenticationScheme] = func() auth.Handler {
		return jwt.NewHandler(monitor, discardLogger(), svcimpl.SystemClock{})
	}
	handlers := core.NewHandlerProvider(schemes, provider)
	provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if authHeader != "" {
		request.Header.Set("Authorization", authHeader)
	}
	request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
	response := httptest.NewRecorder()

	core.Middleware(schemes, discardLogger(), "")(downstream).ServeHTTP(response, request)
	return response
}

// protectedEndpoint returns 200 only when the request carries a succeeded
// authentication result whose principal exposes the subject identifier;
// otherwise it falls back to 401. This is the observable H1 gate.
func protectedEndpoint() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result := core.ResultFromContext(r.Context())
		if result == nil || !result.Succeeded() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if result.Principal.FindFirst(claims.NameIdentifier) == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

// TestBearerTokenValidation is contract H1: a valid Bearer token drives
// end-to-end authentication and unlocks a protected endpoint, while a request
// that is missing, malformed, wrongly signed, expired, or unservable by any
// validator is denied.
func TestBearerTokenValidation(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	verifyKeys := keySet(t, signingKey)

	// A key with the same id but different material forces a signature mismatch.
	wrongKey := newSigningKey(t, strings.Repeat("b", 128), testKid)

	tests := map[string]struct {
		authHeader     func() string
		noValidators   bool
		wantStatusCode int
	}{
		"valid bearer token is authenticated": {
			authHeader:     func() string { return "Bearer " + signToken(t, signingKey, nil) },
			wantStatusCode: http.StatusOK,
		},
		"missing authorization header is denied": {
			authHeader:     func() string { return "" },
			wantStatusCode: http.StatusUnauthorized,
		},
		"non-bearer authorization scheme is denied": {
			authHeader:     func() string { return "Token " + signToken(t, signingKey, nil) },
			wantStatusCode: http.StatusUnauthorized,
		},
		"token signed with a foreign key is denied": {
			authHeader:     func() string { return "Bearer " + signToken(t, wrongKey, nil) },
			wantStatusCode: http.StatusUnauthorized,
		},
		"expired token is denied": {
			authHeader: func() string {
				return "Bearer " + signToken(t, signingKey, func(tok jwxjwt.Token) {
					_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-1*time.Minute))
				})
			},
			wantStatusCode: http.StatusUnauthorized,
		},
		"issuer mismatch is denied": {
			authHeader: func() string {
				return "Bearer " + signToken(t, signingKey, func(tok jwxjwt.Token) {
					_ = tok.Set(jwxjwt.IssuerKey, "attacker.example.com")
				})
			},
			wantStatusCode: http.StatusUnauthorized,
		},
		"no usable validator is denied": {
			authHeader:     func() string { return "Bearer " + signToken(t, signingKey, nil) },
			noValidators:   true,
			wantStatusCode: http.StatusUnauthorized,
		},
	}

	for name, tc := range tests {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := newTestOptions(t, verifyKeys, func(o *jwt.Options) {
				if tc.noValidators {
					o.SecurityTokenValidators = nil
				}
			})

			response := serve(t, opts, tc.authHeader(), protectedEndpoint())
			require.Equal(t, tc.wantStatusCode, response.Code)
		})
	}
}

// TestSaveBearerToken is contract H2: with SaveToken enabled, a successful
// authentication persists the raw bearer token under access_token in the
// authentication properties, and a downstream reader retrieves the same string.
func TestSaveBearerToken(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
		o.SaveToken = true
	})

	token := signToken(t, signingKey, nil)

	var retrieved string
	var retrieveErr error
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := core.ResultFromContext(r.Context())
		if result == nil || !result.Succeeded() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		retrieved, retrieveErr = auth.GetTokenValue(result.Properties, "access_token")
		io.WriteString(w, retrieved)
	})

	response := serve(t, opts, "Bearer "+token, endpoint)

	require.Equal(t, http.StatusOK, response.Code)
	require.NoError(t, retrieveErr)
	require.NotEmpty(t, retrieved, "SaveToken must persist a non-empty token")
	require.Equal(t, token, retrieved, "retrieved token must match the presented bearer token byte-for-byte")
	require.Equal(t, token, response.Body.String())
}

// TestSaveBearerTokenReplacesEventTokens stores a token in the TokenValidated
// event; SaveToken replaces it with access_token (DW-579).
func TestSaveBearerTokenReplacesEventTokens(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	var stored bool
	var storeErr error
	opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
		o.SaveToken = true
		events := jwt.NewEvents()
		events.OnTokenValidated = func(ctx *jwt.TokenValidatedContext) error {
			storeErr = auth.StoreTokens(ctx.Properties(), []*auth.Token{{Name: "other", Value: "other-token"}})
			_, stored = ctx.Properties().Items[auth.TokenKeyPrefix+"other"]
			return nil
		}
		o.SetEvents(events)
	})

	token := signToken(t, signingKey, nil)

	got := map[string]string{}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := core.ResultFromContext(r.Context())
		if result == nil || !result.Succeeded() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		for key, value := range result.Properties.Items {
			if key == auth.TokenNamesKey || strings.HasPrefix(key, auth.TokenKeyPrefix) {
				got[key] = value
			}
		}
	})

	response := serve(t, opts, "Bearer "+token, endpoint)

	require.Equal(t, http.StatusOK, response.Code)
	require.NoError(t, storeErr)
	require.True(t, stored, "the event must have stored its token")
	require.Equal(t, map[string]string{
		auth.TokenNamesKey:                   "access_token",
		auth.TokenKeyPrefix + "access_token": token,
	}, got)
}

// TestMiddlewareResultFromContext is contracts M1 and M2 at the middleware seam:
// a successful authentication places a succeeded result on the request context,
// while an unauthenticated request leaves the context result absent. M3 and M4
// from the source suite are not represented — they exercise a mutable
// user<->result feature that this immutable context-value face does not model.
func TestMiddlewareResultFromContext(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	verifyKeys := keySet(t, signingKey)

	tests := map[string]struct {
		authHeader    func() string
		wantResult    bool
		wantSucceeded bool
	}{
		"successful authentication sets a succeeded result": {
			authHeader:    func() string { return "Bearer " + signToken(t, signingKey, nil) },
			wantResult:    true,
			wantSucceeded: true,
		},
		"unauthenticated request leaves the result absent": {
			authHeader:    func() string { return "" },
			wantResult:    false,
			wantSucceeded: false,
		},
	}

	for name, tc := range tests {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := newTestOptions(t, verifyKeys, nil)

			var seen *auth.Result
			var seenSet bool
			downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = core.ResultFromContext(r.Context())
				seenSet = true
			})

			serve(t, opts, tc.authHeader(), downstream)

			require.True(t, seenSet, "middleware must always reach the downstream handler")
			if tc.wantResult {
				require.NotNil(t, seen, "successful authentication must expose a result on the context")
				require.Equal(t, tc.wantSucceeded, seen.Succeeded())
				require.NotNil(t, seen.Principal)
				require.Equal(t, testSubject, seen.Principal.FindFirst(claims.NameIdentifier).Value)
			} else {
				require.Nil(t, seen, "unauthenticated request must not place a result on the context")
			}
		})
	}
}

// authenticate drives the handler directly (no middleware) so the raw
// authentication result, including its Failure, is observable.
func authenticate(t *testing.T, opts *jwt.Options, authHeader string) (*auth.Result, error) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if authHeader != "" {
		request.Header.Set("Authorization", authHeader)
	}
	handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, discardLogger(), svcimpl.SystemClock{})
	require.NoError(t, handler.Initialize(request, httptest.NewRecorder(), auth.NewScheme(jwt.AuthenticationScheme, "handler")))
	return handler.Authenticate()
}

// stubValidator reads every token and fails validation with a fixed error.
type stubValidator struct{ err error }

func (v stubValidator) CanReadToken(string) bool { return true }
func (v stubValidator) ValidateToken(string, *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	return nil, nil, v.err
}

// TestBearerFailureSurfacesRealError covers DW-222: a genuine validation
// failure is reported as-is and raises OnAuthenticationFailed exactly once.
func TestBearerFailureSurfacesRealError(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	wrongKey := newSigningKey(t, strings.Repeat("b", 128), testKid)

	tests := map[string]struct {
		token        func() string
		wantContains string
	}{
		"expired": {
			token: func() string {
				return signToken(t, signingKey, func(tok jwxjwt.Token) {
					_ = tok.Set(jwxjwt.ExpirationKey, time.Now().Add(-1*time.Hour))
				})
			},
			wantContains: "\"exp\"",
		},
		"foreign signature": {
			token:        func() string { return signToken(t, wrongKey, nil) },
			wantContains: "verif",
		},
		"issuer mismatch": {
			token: func() string {
				return signToken(t, signingKey, func(tok jwxjwt.Token) {
					_ = tok.Set(jwxjwt.IssuerKey, "attacker.example.com")
				})
			},
			wantContains: "\"iss\"",
		},
		"jwt-shaped but not a jwt": {
			token:        func() string { return "abc.def.ghi" },
			wantContains: "failed to parse",
		},
	}

	for name, tc := range tests {
		tc := tc
		token := tc.token
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var calls int
			var seen error
			opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
				events := jwt.NewEvents()
				events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error {
					calls++
					seen = ctx.Error
					return nil
				}
				o.SetEvents(events)
			})

			result, err := authenticate(t, opts, "Bearer "+token())
			require.NoError(t, err)
			require.NotNil(t, result.Failure)
			require.NotEqual(t, "No SecurityTokenValidator available for token.", result.Failure.Error())
			require.Equal(t, 1, calls)
			require.NotNil(t, seen)
			require.ErrorIs(t, result.Failure, seen)
			require.Contains(t, result.Failure.Error(), tc.wantContains)

			response := serve(t, opts, "Bearer "+token(), protectedEndpoint())
			require.Equal(t, http.StatusUnauthorized, response.Code)
		})
	}
}

// TestBearerFailureEventOutcomes covers the event's ability to replace the
// failure result or abort with its own error.
func TestBearerFailureEventOutcomes(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	wrongKey := newSigningKey(t, strings.Repeat("b", 128), testKid)
	token := signToken(t, wrongKey, nil)

	t.Run("event error is returned", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("boom")
		opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
			events := jwt.NewEvents()
			events.OnAuthenticationFailed = func(*jwt.FailedContext) error { return boom }
			o.SetEvents(events)
		})
		result, err := authenticate(t, opts, "Bearer "+token)
		require.Nil(t, result)
		require.ErrorIs(t, err, boom)
	})

	t.Run("event result is returned", func(t *testing.T) {
		t.Parallel()
		opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
			events := jwt.NewEvents()
			events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error {
				ctx.NoResult()
				return nil
			}
			o.SetEvents(events)
		})
		result, err := authenticate(t, opts, "Bearer "+token)
		require.NoError(t, err)
		require.Nil(t, result.Failure)
		require.True(t, result.None)
	})
}

// TestBearerFailureReportsLastValidatorError covers multiple readable
// validators that all fail: the last error wins.
func TestBearerFailureReportsLastValidatorError(t *testing.T) {
	t.Parallel()

	first, second := errors.New("first"), errors.New("second")
	var seen error
	opts := newTestOptions(t, nil, func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{stubValidator{first}, stubValidator{second}}
		events := jwt.NewEvents()
		events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error { seen = ctx.Error; return nil }
		o.SetEvents(events)
	})

	result, err := authenticate(t, opts, "Bearer anything")
	require.NoError(t, err)
	require.ErrorIs(t, result.Failure, second)
	require.ErrorIs(t, seen, second)
}

// TestBearerNoReadableValidatorKeepsGenericFailure covers the no-real-error
// path: the generic failure text is kept and no failure event is raised.
func TestBearerNoReadableValidatorKeepsGenericFailure(t *testing.T) {
	t.Parallel()

	var calls int
	opts := newTestOptions(t, nil, func(o *jwt.Options) {
		events := jwt.NewEvents()
		events.OnAuthenticationFailed = func(*jwt.FailedContext) error { calls++; return nil }
		o.SetEvents(events)
	})

	result, err := authenticate(t, opts, "Bearer not-a-jwt")
	require.NoError(t, err)
	require.EqualError(t, result.Failure, "No SecurityTokenValidator available for token.")
	require.Zero(t, calls)
}

// TestTokenValidatedRejectionFails covers DW-223: an OnTokenValidated error
// fails authentication immediately instead of trying the next validator.
func TestTokenValidatedRejectionFails(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	rejected := errors.New("rejected")
	var validatedCalls, failedCalls int
	opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{jwt.NewSecurityTokenHandler(), jwt.NewSecurityTokenHandler()}
		events := jwt.NewEvents()
		events.OnTokenValidated = func(*jwt.TokenValidatedContext) error { validatedCalls++; return rejected }
		events.OnAuthenticationFailed = func(*jwt.FailedContext) error { failedCalls++; return nil }
		o.SetEvents(events)
	})

	result, err := authenticate(t, opts, "Bearer "+signToken(t, signingKey, nil))
	require.NoError(t, err)
	require.ErrorIs(t, result.Failure, rejected)
	require.Equal(t, 1, validatedCalls)
	require.Zero(t, failedCalls)

	response := serve(t, opts, "Bearer "+signToken(t, signingKey, nil), protectedEndpoint())
	require.Equal(t, http.StatusUnauthorized, response.Code)
}

// TestBearerTokenWhitespaceTolerance covers DW-224: surrounding whitespace in
// the header or the event-supplied token does not break authentication.
func TestBearerTokenWhitespaceTolerance(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)

	t.Run("double space after Bearer", func(t *testing.T) {
		t.Parallel()
		opts := newTestOptions(t, keySet(t, signingKey), nil)
		response := serve(t, opts, "Bearer  "+signToken(t, signingKey, nil), protectedEndpoint())
		require.Equal(t, http.StatusOK, response.Code)
	})

	t.Run("event token with whitespace", func(t *testing.T) {
		t.Parallel()
		token := signToken(t, signingKey, nil)
		opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
			events := jwt.NewEvents()
			events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
				ctx.Token = " " + token + " "
				return nil
			}
			o.SetEvents(events)
		})
		response := serve(t, opts, "", protectedEndpoint())
		require.Equal(t, http.StatusOK, response.Code)
	})
}

// TestBearerNilValidatorIsSkipped covers DW-227: a nil validator entry is
// skipped rather than dereferenced.
func TestBearerNilValidatorIsSkipped(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{nil, jwt.NewSecurityTokenHandler()}
	})
	response := serve(t, opts, "Bearer "+signToken(t, signingKey, nil), protectedEndpoint())
	require.Equal(t, http.StatusOK, response.Code)
}

// TestBearerEventsFallback covers DW-227: an events value that is not a
// non-nil *Events falls back to the defaults instead of panicking.
func TestBearerEventsFallback(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	tests := map[string]any{
		"wrong type":  "not-events",
		"nil *Events": (*jwt.Events)(nil),
	}
	for name, events := range tests {
		events := events
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) { o.SetEvents(events) })
			response := serve(t, opts, "Bearer "+signToken(t, signingKey, nil), protectedEndpoint())
			require.Equal(t, http.StatusOK, response.Code)
		})
	}
}

// TestBearerIssuedFromIssuedAt covers DW-229: Properties.Issued is taken from
// iat (not nbf) and left unset when iat is absent.
func TestBearerIssuedFromIssuedAt(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	iat := time.Now().Add(-2 * time.Minute).Truncate(time.Second)

	tests := map[string]struct {
		mutate     func(jwxjwt.Token)
		wantIssued *time.Time
	}{
		"iat without nbf": {
			mutate:     func(tok jwxjwt.Token) { _ = tok.Set(jwxjwt.IssuedAtKey, iat) },
			wantIssued: &iat,
		},
		"no iat": {
			mutate: func(tok jwxjwt.Token) {
				_ = tok.Set(jwxjwt.NotBeforeKey, time.Now().Add(-time.Minute))
			},
		},
	}

	for name, tc := range tests {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, signingKey), nil)
			result, err := authenticate(t, opts, "Bearer "+signToken(t, signingKey, tc.mutate))
			require.NoError(t, err)
			require.True(t, result.Succeeded())
			issued := result.Properties.Issued()
			if tc.wantIssued == nil {
				require.Nil(t, issued)
				return
			}
			require.NotNil(t, issued)
			require.True(t, issued.Equal(*tc.wantIssued), "Issued = %v, want %v", issued, tc.wantIssued)
		})
	}
}

// plainToken is a SecurityToken that does not implement IssuedAtProvider.
type plainToken struct{}

func (plainToken) ValidTo() time.Time   { return time.Now().Add(time.Hour) }
func (plainToken) ValidFrom() time.Time { return time.Now().Add(-time.Hour) }

// plainValidator accepts every token and returns a plainToken.
type plainValidator struct{}

func (plainValidator) CanReadToken(string) bool { return true }
func (plainValidator) ValidateToken(string, *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	identity := claims.NewClaimsIdentity(claims.WithAuthenticationType(jwt.AuthenticationScheme))
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity)), plainToken{}, nil
}

// TestBearerIssuedUnsetForCustomToken covers DW-229 for a custom SecurityToken
// without the optional iat face: Issued is left unset (nbf is no longer used).
func TestBearerIssuedUnsetForCustomToken(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(t, nil, func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{plainValidator{}}
	})
	result, err := authenticate(t, opts, "Bearer anything")
	require.NoError(t, err)
	require.True(t, result.Succeeded())
	require.Nil(t, result.Properties.Issued())
}

// zeroLifetimeToken is a custom SecurityToken whose lifetime claims are all
// absent, which the public contract expresses as zero times.
type zeroLifetimeToken struct{}

func (zeroLifetimeToken) ValidTo() time.Time   { return time.Time{} }
func (zeroLifetimeToken) ValidFrom() time.Time { return time.Time{} }

// zeroLifetimeValidator accepts every token and returns a zeroLifetimeToken.
type zeroLifetimeValidator struct{}

func (zeroLifetimeValidator) CanReadToken(string) bool { return true }
func (zeroLifetimeValidator) ValidateToken(string, *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	identity := claims.NewClaimsIdentity(claims.WithAuthenticationType(jwt.AuthenticationScheme))
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity)), zeroLifetimeToken{}, nil
}

// TestBearerExpiresFromExpiration covers DW-240: Properties.Expires mirrors a
// present exp and stays unset when exp is absent, rather than carrying a zero
// time that downstream consumers would read as already expired.
func TestBearerExpiresFromExpiration(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	exp := time.Now().Add(45 * time.Minute).Truncate(time.Second)

	tests := map[string]struct {
		validator   jwt.SecurityTokenValidator
		mutate      func(jwxjwt.Token)
		wantExpires *time.Time
		wantSet     bool
		noIssued    bool
	}{
		"exp present": {
			mutate:      func(tok jwxjwt.Token) { _ = tok.Set(jwxjwt.ExpirationKey, exp) },
			wantExpires: &exp,
			wantSet:     true,
		},
		"exp nbf iat absent": {
			mutate: func(tok jwxjwt.Token) {
				_ = tok.Remove(jwxjwt.ExpirationKey)
				_ = tok.Remove(jwxjwt.NotBeforeKey)
				_ = tok.Remove(jwxjwt.IssuedAtKey)
			},
			noIssued: true,
		},
		"custom token zero ValidTo": {
			validator: zeroLifetimeValidator{},
		},
		"custom token non-zero ValidTo": {
			validator: plainValidator{},
			wantSet:   true,
		},
	}

	for name, tc := range tests {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
				if tc.validator != nil {
					o.SecurityTokenValidators = []jwt.SecurityTokenValidator{tc.validator}
				}
			})
			result, err := authenticate(t, opts, "Bearer "+signToken(t, signingKey, tc.mutate))
			require.NoError(t, err)
			require.True(t, result.Succeeded())
			expires := result.Properties.Expires()
			if tc.noIssued {
				require.Nil(t, result.Properties.Issued())
			}
			if !tc.wantSet {
				require.Nil(t, expires)
				return
			}
			require.NotNil(t, expires)
			if tc.wantExpires != nil {
				require.True(t, expires.Equal(*tc.wantExpires), "Expires = %v, want %v", expires, tc.wantExpires)
			}
		})
	}
}

// TestBearerFailureEventOptional covers an Events literal without
// OnAuthenticationFailed: a failed validation still fails, without a panic.
func TestBearerFailureEventOptional(t *testing.T) {
	t.Parallel()

	signingKey := newSigningKey(t, strings.Repeat("a", 128), testKid)
	wrongKey := newSigningKey(t, strings.Repeat("b", 128), testKid)
	opts := newTestOptions(t, keySet(t, signingKey), func(o *jwt.Options) {
		o.SetEvents(&jwt.Events{
			OnMessageReceived: func(*jwt.MessageReceivedContext) error { return nil },
			OnTokenValidated:  func(*jwt.TokenValidatedContext) error { return nil },
		})
	})
	token := signToken(t, wrongKey, nil)

	result, err := authenticate(t, opts, "Bearer "+token)
	require.NoError(t, err)
	require.NotNil(t, result.Failure)

	response := serve(t, opts, "Bearer "+token, protectedEndpoint())
	require.Equal(t, http.StatusUnauthorized, response.Code)
}
