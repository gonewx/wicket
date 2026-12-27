// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/hosting"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

const missingAudienceWarning = "a JWT bearer token was refused because its typ is JWT or missing and no audience is configured"

// signCompact signs a token with exactly the given header parameters next to
// alg. Claims replace or extend the standard ones.
func signCompact(t *testing.T, alg jwa.SignatureAlgorithm, key any, header, claims map[string]any) string {
	t.Helper()
	all := map[string]any{
		"iss": testIssuer,
		"aud": testAudience,
		"sub": testSubject,
		"exp": time.Now().Add(30 * time.Minute).Unix(),
	}
	maps.Copy(all, claims)
	payload, err := json.Marshal(all)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	for name, value := range header {
		require.NoError(t, headers.Set(name, value))
	}
	signed, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

// typedToken signs a token of the given type with the key of bearerKey.
func typedToken(t *testing.T, typ string, claims map[string]any) string {
	return signCompact(t, jwa.HS256(), bearerKey(t), map[string]any{"typ": typ}, claims)
}

func untypedToken(t *testing.T) string {
	return signCompact(t, jwa.HS256(), bearerKey(t), nil, nil)
}

func validate(token string, parameters *jwt.TokenValidationParameters) error {
	_, _, err := jwt.NewSecurityTokenHandler().ValidateToken(token, parameters)
	return err
}

func TestTokenTypes(t *testing.T) {
	t.Parallel()
	const always, withAudience, never = "always", "with an audience", "never"
	tokens := map[string]struct{ token, accepted string }{
		"missing": {untypedToken(t), withAudience},
	}
	for typ, accepted := range map[string]string{
		"at+jwt":                              always,
		"application/at+jwt":                  always,
		"AT+JWT":                              always,
		"Application/At+Jwt":                  always,
		"JWT":                                 withAudience,
		"jwt":                                 withAudience,
		"application/jwt":                     withAudience,
		"token-introspection+jwt":             never,
		"application/token-introspection+jwt": never,
		"logout+jwt":                          never,
		"dpop+jwt":                            never,
		"oauth-authz-req+jwt":                 never,
		"secevent+jwt":                        never,
		"JWS":                                 never,
		"":                                    never,
		"application/":                        never,
		"application/application/at+jwt":      never,
		"application/application/JWT":         never,
		" at+jwt":                             never,
		"at+jwt ":                             never,
		"application/ at+jwt":                 never,
		" JWT":                                never,
		"at+jwt;v=1":                          never,
	} {
		tokens[fmt.Sprintf("%q", typ)] = struct{ token, accepted string }{typedToken(t, typ, nil), accepted}
	}
	for name, tc := range tokens {
		for _, signed := range []bool{true, false} {
			for _, audience := range []string{testAudience, ""} {
				t.Run(fmt.Sprintf("%s signed=%v audience=%v", name, signed, audience != ""), func(t *testing.T) {
					t.Parallel()
					err := validate(tc.token, &jwt.TokenValidationParameters{
						ValidIssuer:         testIssuer,
						ValidAudience:       audience,
						Keys:                keySet(t, bearerKey(t)),
						RequireSignedTokens: signed,
						ValidateLifetime:    true,
					})
					if tc.accepted == always || tc.accepted == withAudience && audience != "" {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, jwt.ErrTokenTypeNotAccepted)
					}
				})
			}
		}
	}
}

func TestValidTypesReplaceTheDefault(t *testing.T) {
	t.Parallel()
	accessToken, plain, missing := typedToken(t, "at+jwt", nil), typedToken(t, "JWT", nil), untypedToken(t)
	custom, bare, empty := typedToken(t, "example+jwt", nil), typedToken(t, "application/", nil), typedToken(t, "", nil)
	for name, tc := range map[string]struct {
		types             []string
		accepted, refused []string
	}{
		"only at+jwt":        {[]string{"at+jwt"}, []string{accessToken}, []string{plain, missing, custom, empty}},
		"only JWT":           {[]string{"JWT"}, []string{plain}, []string{accessToken, missing, custom, empty}},
		"both":               {[]string{"at+jwt", "JWT"}, []string{accessToken, plain}, []string{missing, custom, empty}},
		"empty string":       {[]string{""}, []string{missing}, []string{accessToken, plain, custom, bare, empty}},
		"custom":             {[]string{"example+jwt"}, []string{custom}, []string{accessToken, plain, missing}},
		"case and prefix":    {[]string{"Application/Example+JWT"}, []string{custom}, []string{accessToken, plain, missing}},
		"prefix and nothing": {[]string{"application/"}, nil, []string{accessToken, plain, missing, bare, empty}},
	} {
		for _, audience := range []string{testAudience, ""} {
			t.Run(fmt.Sprintf("%s audience=%v", name, audience != ""), func(t *testing.T) {
				t.Parallel()
				parameters := &jwt.TokenValidationParameters{
					ValidAudience:       audience,
					Keys:                keySet(t, bearerKey(t)),
					RequireSignedTokens: true,
					ValidateLifetime:    true,
					ValidTypes:          tc.types,
				}
				for _, token := range tc.accepted {
					require.NoError(t, validate(token, parameters))
				}
				for _, token := range tc.refused {
					require.ErrorIs(t, validate(token, parameters), jwt.ErrTokenTypeNotAccepted)
				}
			})
		}
	}
}

// The type is checked after the signature and before the claims.
func TestTokenTypeCheckOrder(t *testing.T) {
	t.Parallel()
	parameters := &jwt.TokenValidationParameters{
		ValidIssuer:         "another issuer",
		ValidAudience:       testAudience,
		Keys:                keySet(t, bearerKey(t)),
		RequireSignedTokens: true,
		ValidateLifetime:    true,
	}
	expired := map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}
	require.ErrorIs(t, validate(typedToken(t, "logout+jwt", expired), parameters), jwt.ErrTokenTypeNotAccepted)

	forged := signCompact(t, jwa.HS256(), []byte("another secret of sufficient length"), map[string]any{"typ": "logout+jwt", "kid": testKid}, nil)
	err := validate(forged, parameters)
	require.ErrorIs(t, err, jws.VerificationError())
	require.NotErrorIs(t, err, jwt.ErrTokenTypeNotAccepted)
}

func TestTokenTypeErrorsNameReasonAndRemedy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		token string
		types []string
		want  []string
	}{
		"JWT without an audience":        {typedToken(t, "JWT", nil), nil, []string{`typ is "JWT" and no audience is configured`, "Options.Audience", "ValidateOptions", "ValidTypes"}},
		"no type without an audience":    {untypedToken(t), nil, []string{"typ is missing and no audience is configured", "Options.Audience", "ValidateOptions", "ValidTypes"}},
		"other type":                     {typedToken(t, "example+jwt", nil), nil, []string{`typ is "example+jwt"`, "ValidTypes"}},
		"type that is not in the list":   {typedToken(t, "JWT", nil), []string{"at+jwt"}, []string{`typ is "JWT"`, "ValidTypes does not list it"}},
		"missing type that is not in it": {untypedToken(t), []string{"at+jwt"}, []string{"typ is missing", "ValidTypes does not list it"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			events, seen := jwt.NewEvents(), error(nil)
			events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error {
				seen = ctx.Error
				return nil
			}
			opts := newTestOptions(t, keySet(t, bearerKey(t)), func(o *jwt.Options) {
				o.IncludeBearerChallenge = true
				o.TokenValidationParameters.ValidAudience = ""
				o.TokenValidationParameters.ValidTypes = tc.types
			})
			opts.SetEvents(events)
			response := challengeOnce(t, opts, "Bearer "+tc.token)
			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Equal(t, []string{`Bearer error="invalid_token", error_description="The token type is not accepted"`},
				response.Header().Values("WWW-Authenticate"))
			require.Empty(t, response.Body.String())
			require.ErrorIs(t, seen, jwt.ErrTokenTypeNotAccepted)
			require.ErrorContains(t, seen, jwt.ErrTokenTypeNotAccepted.Error()+": ")
			for _, part := range tc.want {
				require.ErrorContains(t, seen, part)
			}
		})
	}
}

// A validator of the host decides about the type on its own.
func TestTokenTypeIsLeftToCustomValidators(t *testing.T) {
	t.Parallel()
	opts := newTestOptions(t, nil, func(o *jwt.Options) {
		o.TokenValidationParameters.ValidAudience = ""
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{foreignValidator{}}
	})
	require.True(t, accepts(t, opts, typedToken(t, "logout+jwt", nil)))
}

func TestPlainTokensNeedAConfiguredAudience(t *testing.T) {
	t.Parallel()
	audienceOption := []jwxjwt.ValidateOption{jwxjwt.WithAudience(testAudience)}
	for name, tc := range map[string]struct {
		configure func(*jwt.Options)
		plain     bool
	}{
		"nothing":                     {func(*jwt.Options) {}, false},
		"Options.Audience":            {func(o *jwt.Options) { o.Audience = testAudience }, true},
		"ValidAudience":               {func(o *jwt.Options) { o.TokenValidationParameters.ValidAudience = testAudience }, true},
		"option of the options":       {func(o *jwt.Options) { o.ValidateOptions = audienceOption }, false},
		"option of the parameters":    {func(o *jwt.Options) { o.TokenValidationParameters.ValidateOptions = audienceOption }, false},
		"option and Options.Audience": {func(o *jwt.Options) { o.ValidateOptions = audienceOption; o.Audience = testAudience }, true},
		"option and ValidTypes": {func(o *jwt.Options) {
			o.ValidateOptions = audienceOption
			o.TokenValidationParameters.ValidTypes = []string{"at+jwt", "JWT"}
		}, true},
		"parameter option, ValidTypes": {func(o *jwt.Options) {
			o.TokenValidationParameters.ValidateOptions = audienceOption
			o.TokenValidationParameters.ValidTypes = []string{"at+jwt", "JWT"}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, bearerKey(t)), func(o *jwt.Options) {
				o.TokenValidationParameters.ValidAudience = ""
				tc.configure(o)
			})
			require.Equal(t, tc.plain, accepts(t, opts, typedToken(t, "JWT", nil)))
			require.True(t, accepts(t, opts, typedToken(t, "at+jwt", nil)))
		})
	}
}

// authenticateLogged authenticates one request with a handler of its own.
func authenticateLogged(t *testing.T, opts *jwt.Options, logs *logRecords, scheme, token string) *auth.Result {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, logs.logger(), svcimpl.SystemClock{})
	if err := handler.Initialize(request, httptest.NewRecorder(), auth.NewScheme(scheme, "handler")); err != nil {
		t.Error(err)
		return auth.NoResult()
	}
	result, err := handler.Authenticate()
	if err != nil {
		t.Error(err)
		return auth.NoResult()
	}
	again, err := handler.Authenticate()
	if err != nil || again != result {
		t.Errorf("authenticating again returned %v (error %v), want the same result", again, err)
	}
	return result
}

func TestMissingAudienceIsReportedOnce(t *testing.T) {
	t.Parallel()
	audienceOption := []jwxjwt.ValidateOption{jwxjwt.WithAudience(testAudience)}
	withoutAudience := func(t *testing.T, configure func(*jwt.Options)) *jwt.Options {
		return newTestOptions(t, keySet(t, bearerKey(t)), func(o *jwt.Options) {
			o.TokenValidationParameters.ValidAudience = ""
			if configure != nil {
				configure(o)
			}
		})
	}
	for name, configure := range map[string]func(*jwt.Options){
		"no audience":              nil,
		"option of the options":    func(o *jwt.Options) { o.ValidateOptions = audienceOption },
		"option of the parameters": func(o *jwt.Options) { o.TokenValidationParameters.ValidateOptions = audienceOption },
		"event replaces the parameters": func(o *jwt.Options) {
			o.ValidateOptions = audienceOption
			events := jwt.NewEvents()
			events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
				ctx.Options.TokenValidationParameters = &jwt.TokenValidationParameters{
					Keys:                ctx.Options.TokenValidationParameters.Keys,
					RequireSignedTokens: true,
				}
				return nil
			}
			o.SetEvents(events)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs, scheme, opts := &logRecords{}, uniqueScheme(t), withoutAudience(t, configure)
			plain, missing := typedToken(t, "JWT", nil), untypedToken(t)
			var group sync.WaitGroup
			for i := range 200 {
				group.Go(func() {
					token := plain
					if i%2 == 1 {
						token = missing
					}
					if result := authenticateLogged(t, opts, logs, scheme, token); !errors.Is(result.Failure, jwt.ErrTokenTypeNotAccepted) {
						t.Errorf("failure = %v", result.Failure)
					}
				})
			}
			group.Wait()
			require.Equal(t, 1, logs.count(missingAudienceWarning))
			require.Len(t, logs.all(), 1)
			record := logs.all()[0]
			require.Contains(t, record["msg"], "Options.Audience")
			require.Contains(t, record["msg"], "ValidTypes")
			require.Contains(t, []any{"JWT", ""}, record["typ"])
			delete(record, "time")
			delete(record, "msg")
			delete(record, "typ")
			require.Equal(t, map[string]any{"level": "WARN", "scheme": scheme}, record, "nothing of the token but its type")
		})
	}

	t.Run("new options for every request", func(t *testing.T) {
		t.Parallel()
		logs, scheme := &logRecords{}, uniqueScheme(t)
		for range 20 {
			authenticateLogged(t, withoutAudience(t, nil), logs, scheme, typedToken(t, "JWT", nil))
		}
		require.Equal(t, 16, logs.count(missingAudienceWarning))
	})

	t.Run("not reported", func(t *testing.T) {
		t.Parallel()
		logs := &logRecords{}
		forged := signCompact(t, jwa.HS256(), []byte("another secret of sufficient length"), map[string]any{"typ": "JWT", "kid": testKid}, nil)
		require.False(t, authenticateLogged(t, withoutAudience(t, nil), logs, uniqueScheme(t), forged).Succeeded(), "invalid signature")
		require.True(t, authenticateLogged(t, withoutAudience(t, nil), logs, uniqueScheme(t), typedToken(t, "at+jwt", nil)).Succeeded())
		require.False(t, authenticateLogged(t, withoutAudience(t, nil), logs, uniqueScheme(t), typedToken(t, "logout+jwt", nil)).Succeeded(), "other type")
		listed := withoutAudience(t, func(o *jwt.Options) { o.TokenValidationParameters.ValidTypes = []string{"at+jwt"} })
		require.False(t, authenticateLogged(t, listed, logs, uniqueScheme(t), typedToken(t, "JWT", nil)).Succeeded(), "type that is not listed")

		events := jwt.NewEvents()
		events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error {
			ctx.Result = auth.NoResult()
			return nil
		}
		decided := withoutAudience(t, func(o *jwt.Options) { o.SetEvents(events) })
		require.NoError(t, authenticateLogged(t, decided, logs, uniqueScheme(t), typedToken(t, "JWT", nil)).Failure, "result of the event")
		require.Empty(t, logs.all())
	})
}

// The scheme that refused the token reports it, not the one that forwarded
// the request to it.
func TestMissingAudienceIsReportedByTheForwardingTarget(t *testing.T) {
	t.Parallel()
	logs, outer, inner := &logRecords{}, uniqueScheme(t), uniqueScheme(t)
	schemes := core.NewSchemeProvider(auth.NewOptions())
	provider := newKeyedProvider()
	for _, name := range []string{outer, inner} {
		require.NoError(t, schemes.AddScheme(auth.NewScheme(name, "handler")))
		opts := newTestOptions(t, keySet(t, bearerKey(t)), func(o *jwt.Options) {
			o.TokenValidationParameters.ValidAudience = ""
			if name == outer {
				o.SetForwardAuthenticate(inner)
			}
		})
		provider.factories[name] = func() auth.Handler {
			return jwt.NewHandler(staticOptionsMonitor{opts: opts}, logs.logger(), svcimpl.SystemClock{})
		}
	}
	service := core.NewService(schemes, core.NewHandlerProvider(schemes, provider))
	provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(service)

	for range 3 {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Authorization", "Bearer "+typedToken(t, "JWT", nil))
		request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
		result, err := service.Authenticate(request, httptest.NewRecorder(), outer)
		require.NoError(t, err)
		require.ErrorIs(t, result.Failure, jwt.ErrTokenTypeNotAccepted)
	}
	require.Len(t, logs.all(), 1)
	require.Equal(t, 1, logs.count(missingAudienceWarning))
	require.Equal(t, inner, logs.all()[0]["scheme"])
}

// The options are shared by all requests, so keys an event loads once are
// there for the requests that follow.
func TestKeysLoadedOnceByAnEvent(t *testing.T) {
	t.Parallel()
	for _, audience := range []string{testAudience, ""} {
		t.Run(fmt.Sprintf("audience=%v", audience != ""), func(t *testing.T) {
			t.Parallel()
			var load sync.Once
			events := jwt.NewEvents()
			events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
				load.Do(func() { ctx.Options.TokenValidationParameters.Keys = keySet(t, bearerKey(t)) })
				return nil
			}
			opts := newTestOptions(t, jwk.NewSet(), func(o *jwt.Options) { o.TokenValidationParameters.ValidAudience = audience })
			opts.SetEvents(events)
			token := typedToken(t, "at+jwt", map[string]any{"sub": testSubject})
			for range 3 {
				require.Equal(t, http.StatusOK, serve(t, opts, "Bearer "+token, protectedEndpoint()).Code)
			}
		})
	}
}

// Requests that arrive while an event replaces the parameters of the shared
// options do not race with it. It takes -race to see that.
func TestParametersReplacedOnceByAnEvent(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		audience string
		warnings int
	}{
		"with an audience":    {testAudience, 0},
		"without an audience": {"", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var replace sync.Once
			keys := keySet(t, bearerKey(t))
			events := jwt.NewEvents()
			events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
				replace.Do(func() {
					parameters := jwt.NewTokenValidationParameters()
					parameters.ValidIssuer = testIssuer
					parameters.ValidAudience = tc.audience
					parameters.Keys = keys
					ctx.Options.TokenValidationParameters = parameters
				})
				return nil
			}
			opts := jwt.NewOptions()
			opts.SetEvents(events)
			logs, scheme, token := &logRecords{}, uniqueScheme(t), typedToken(t, "JWT", nil)
			start := make(chan struct{})
			var group sync.WaitGroup
			for range 60 {
				group.Go(func() {
					<-start
					result := authenticateLogged(t, opts, logs, scheme, token)
					if tc.audience != "" && !result.Succeeded() {
						t.Errorf("refused: %v", result.Failure)
					}
					if tc.audience == "" && !errors.Is(result.Failure, jwt.ErrTokenTypeNotAccepted) {
						t.Errorf("failure = %v", result.Failure)
					}
				})
			}
			close(start)
			group.Wait()
			require.Equal(t, tc.warnings, logs.count(missingAudienceWarning))
			require.Len(t, logs.all(), tc.warnings)
		})
	}
}

// embeddingHandler is a handler of a host that wraps the bearer handler.
type embeddingHandler struct {
	*jwt.Handler
	result *auth.Result
}

func (h embeddingHandler) Authenticate() (*auth.Result, error) { return h.result, nil }

var (
	_ auth.Handler         = (*jwt.Handler)(nil)
	_ auth.HandlerOverride = (*jwt.Handler)(nil)
)

func TestEmbeddingHostKeepsItsAuthenticate(t *testing.T) {
	t.Parallel()
	want := auth.NoResult()
	var handler auth.Handler = embeddingHandler{Handler: jwt.NewHandler(staticOptionsMonitor{}, discardLogger(), svcimpl.SystemClock{}), result: want}
	got, err := handler.Authenticate()
	require.NoError(t, err)
	require.Same(t, want, got)
}
