// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/lestrrat-go/jwx/v3/jwk"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

const (
	noEffectWarning        = "have no effect"
	uncheckedIssuerWarning = "issuer of JWT bearer tokens is not checked"
	resetIgnoredWarning    = "WithResetValidators"
)

func bearerKey(t *testing.T) jwk.Key {
	return newSigningKey(t, strings.Repeat("a", 128), testKid)
}

// accepts reports whether a handler with these options accepts the token.
func accepts(t *testing.T, opts *jwt.Options, token string) bool {
	t.Helper()
	result, err := authenticate(t, opts, "Bearer "+token)
	require.NoError(t, err)
	return result.Succeeded()
}

func issuedBy(t *testing.T, key jwk.Key, issuer string) string {
	return signToken(t, key, func(token jwxjwt.Token) { _ = token.Set(jwxjwt.IssuerKey, issuer) })
}

func addressedTo(t *testing.T, key jwk.Key, audience ...string) string {
	return signToken(t, key, func(token jwxjwt.Token) { _ = token.Set(jwxjwt.AudienceKey, audience) })
}

func expiringAt(t *testing.T, key jwk.Key, at time.Time) string {
	return signToken(t, key, func(token jwxjwt.Token) { _ = token.Set(jwxjwt.ExpirationKey, at) })
}

func clockAt(at time.Time) jwxjwt.Clock { return jwxjwt.ClockFunc(func() time.Time { return at }) }

func TestValidateOptionsRefuseTokens(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	withTenant := func(tenant string) string {
		return signToken(t, key, func(token jwxjwt.Token) { _ = token.Set("tenant", tenant) })
	}
	for name, tc := range map[string]struct {
		option         jwxjwt.ValidateOption
		meets, refused string
	}{
		"issuer":         {jwxjwt.WithIssuer("right"), issuedBy(t, key, "right"), issuedBy(t, key, "wrong")},
		"audience":       {jwxjwt.WithAudience("mine"), addressedTo(t, key, "mine"), addressedTo(t, key, "theirs")},
		"claim value":    {jwxjwt.WithClaimValue("tenant", "a"), withTenant("a"), withTenant("b")},
		"required claim": {jwxjwt.WithRequiredClaim("tenant"), withTenant("a"), issuedBy(t, key, testIssuer)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.TokenValidationParameters.ValidIssuer = ""
				o.TokenValidationParameters.ValidAudience = ""
				o.TokenValidationParameters.ValidTypes = []string{"JWT"}
				o.ValidateOptions = []jwxjwt.ValidateOption{tc.option}
			})
			require.True(t, accepts(t, opts, tc.meets), "a token meeting the condition")
			require.False(t, accepts(t, opts, tc.refused), "a token not meeting the condition")
			require.False(t, accepts(t, opts, expiringAt(t, key, time.Now().Add(-time.Hour))), "an expired token")
		})
	}
}

func TestValidateOptionsCombineWithParameters(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)

	issuers := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.TokenValidationParameters.ValidIssuer = "a"
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithIssuer("b")}
	})
	require.False(t, accepts(t, issuers, issuedBy(t, key, "a")))
	require.False(t, accepts(t, issuers, issuedBy(t, key, "b")))

	audiences := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.Audience = "x"
		o.TokenValidationParameters.ValidAudience = ""
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithAudience("y")}
	})
	require.False(t, accepts(t, audiences, addressedTo(t, key, "x")))
	require.False(t, accepts(t, audiences, addressedTo(t, key, "y")))
	require.True(t, accepts(t, audiences, addressedTo(t, key, "x", "y")))

	// The conditions of both lists hold, too.
	lists := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.TokenValidationParameters.ValidAudience = ""
		o.TokenValidationParameters.ValidTypes = []string{"JWT"}
		o.TokenValidationParameters.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithAudience("x")}
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithAudience("y")}
	})
	require.False(t, accepts(t, lists, addressedTo(t, key, "x")))
	require.False(t, accepts(t, lists, addressedTo(t, key, "y")))
	require.True(t, accepts(t, lists, addressedTo(t, key, "x", "y")))
}

// A clock, a skew and a truncation of Options.ValidateOptions replace the
// fields of the parameters and are replaced by those of the ValidateOptions of
// the parameters.
func TestValidateOptionsPrecedence(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	expires := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	token := expiringAt(t, key, expires)
	before, after := clockAt(expires.Add(-time.Hour)), clockAt(expires.Add(time.Hour))
	late := clockAt(expires.Add(10 * time.Minute))
	list := func(options ...jwxjwt.ValidateOption) []jwxjwt.ValidateOption { return options }

	for name, tc := range map[string]struct {
		clock            jwxjwt.Clock
		skew             time.Duration
		options          []jwxjwt.ValidateOption
		parameterOptions []jwxjwt.ValidateOption
		accepted         bool
	}{
		"clock of the field":                            {clock: after},
		"clock of the options over the field":           {clock: after, options: list(jwxjwt.WithClock(before)), accepted: true},
		"later clock of the options over the field":     {clock: before, options: list(jwxjwt.WithClock(after))},
		"clock of the parameter options over all":       {clock: before, options: list(jwxjwt.WithClock(before)), parameterOptions: list(jwxjwt.WithClock(after))},
		"earlier clock of the parameter options":        {clock: after, options: list(jwxjwt.WithClock(after)), parameterOptions: list(jwxjwt.WithClock(before)), accepted: true},
		"skew of the field":                             {clock: late, skew: 20 * time.Minute, accepted: true},
		"smaller skew of the options over the field":    {clock: late, skew: 20 * time.Minute, options: list(jwxjwt.WithAcceptableSkew(0))},
		"larger skew of the options over the field":     {clock: late, options: list(jwxjwt.WithAcceptableSkew(20 * time.Minute)), accepted: true},
		"smaller skew of the parameter options":         {clock: late, options: list(jwxjwt.WithAcceptableSkew(20 * time.Minute)), parameterOptions: list(jwxjwt.WithAcceptableSkew(0))},
		"larger skew of the parameter options":          {clock: late, options: list(jwxjwt.WithAcceptableSkew(0)), parameterOptions: list(jwxjwt.WithAcceptableSkew(20 * time.Minute)), accepted: true},
		"truncation of nobody":                          {clock: late, skew: time.Minute},
		"truncation of the options":                     {clock: late, skew: time.Minute, options: list(jwxjwt.WithTruncation(time.Hour)), accepted: true},
		"truncation of the parameter options alone":     {clock: late, skew: time.Minute, parameterOptions: list(jwxjwt.WithTruncation(time.Hour)), accepted: true},
		"finer truncation of the parameter options":     {clock: late, skew: time.Minute, options: list(jwxjwt.WithTruncation(time.Hour)), parameterOptions: list(jwxjwt.WithTruncation(time.Second))},
		"coarser truncation of the parameter options":   {clock: late, skew: time.Minute, options: list(jwxjwt.WithTruncation(time.Second)), parameterOptions: list(jwxjwt.WithTruncation(time.Hour)), accepted: true},
		"default truncation is one second":              {clock: clockAt(expires.Add(900 * time.Millisecond)), skew: 500 * time.Millisecond, accepted: true},
		"no truncation of the options over the default": {clock: clockAt(expires.Add(900 * time.Millisecond)), skew: 500 * time.Millisecond, options: list(jwxjwt.WithTruncation(0))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.TokenValidationParameters.Clock = tc.clock
				o.TokenValidationParameters.ClockSkew = tc.skew
				o.TokenValidationParameters.ValidateOptions = tc.parameterOptions
				o.ValidateOptions = tc.options
			})
			require.Equal(t, tc.accepted, accepts(t, opts, token))
		})
	}
}

func TestValidateOptionsKeepLifetimeCheck(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	expired := expiringAt(t, key, time.Now().Add(-time.Hour))
	reset := []jwxjwt.ValidateOption{jwxjwt.WithResetValidators(true)}

	opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) { o.ValidateOptions = reset })
	require.False(t, accepts(t, opts, expired))
	require.True(t, accepts(t, opts, signToken(t, key, nil)))
	require.False(t, accepts(t, opts, issuedBy(t, key, "other")))
	opts = newTestOptions(t, keySet(t, key), func(o *jwt.Options) { o.ValidateOptions = reset })
	logs := &logRecords{}
	logs.initialize(t, opts, uniqueScheme(t))
	require.Equal(t, 1, logs.count(resetIgnoredWarning))
	require.Len(t, logs.all(), 1)

	opts = newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.ValidateOptions = reset
		o.TokenValidationParameters.ValidateLifetime = false
	})
	require.True(t, accepts(t, opts, expired), "ValidateLifetime decides")

	// The same option of the parameters keeps its effect and is not reported.
	opts = newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithResetValidators(false)}
		o.TokenValidationParameters.ValidateOptions = reset
	})
	require.True(t, accepts(t, opts, expired))
	logs = &logRecords{}
	logs.initialize(t, opts, uniqueScheme(t))
	require.Empty(t, logs.all())
}

func TestValidateOptionsInvalidValues(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	valid := signToken(t, key, nil)
	wrongIssuer := issuedBy(t, key, "other")

	for name, place := range map[string]func(*jwt.Options, []jwxjwt.ValidateOption){
		"options":           func(o *jwt.Options, v []jwxjwt.ValidateOption) { o.ValidateOptions = v },
		"parameter options": func(o *jwt.Options, v []jwxjwt.ValidateOption) { o.TokenValidationParameters.ValidateOptions = v },
	} {
		with := func(options ...jwxjwt.ValidateOption) *jwt.Options {
			return newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.TokenValidationParameters.ValidIssuer = ""
				place(o, options)
			})
		}
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				require.True(t, accepts(t, with(nil), valid))
				skipped := with(nil, jwxjwt.WithIssuer(testIssuer), nil)
				require.True(t, accepts(t, skipped, valid))
				require.False(t, accepts(t, skipped, wrongIssuer))
				require.False(t, accepts(t, with(jwxjwt.WithClock(nil)), valid))
				require.False(t, accepts(t, with(jwxjwt.WithAcceptableSkew(-time.Second)), valid))
			})
		})
	}
}

// parameterRecorder is a validator of the host that keeps the parameters it
// was given.
type parameterRecorder struct {
	received *jwt.TokenValidationParameters
}

func (*parameterRecorder) CanReadToken(string) bool { return true }
func (v *parameterRecorder) ValidateToken(_ string, parameters *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	v.received = parameters
	return nil, nil, errors.New("details of the host validator")
}

func TestValidateOptionsWithoutParameters(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	without := func() *jwt.Options {
		return newTestOptions(t, nil, func(o *jwt.Options) {
			o.TokenValidationParameters = nil
			o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithIssuer(testIssuer)}
		})
	}
	require.False(t, accepts(t, without(), signToken(t, key, nil)), "no key verifies the token")

	opts := without()
	recorder := &parameterRecorder{}
	opts.SecurityTokenValidators = []jwt.SecurityTokenValidator{recorder}
	require.False(t, accepts(t, opts, "token"))
	require.NotNil(t, recorder.received)
	require.True(t, recorder.received.RequireSignedTokens)
	require.True(t, recorder.received.ValidateLifetime)
	require.Len(t, recorder.received.ValidateOptions, 1)
}

func TestValidateOptionsLeaveSharedOptionsUnchanged(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	// Spare capacity would let an append of one request reach another.
	option, parameterOption := jwxjwt.WithIssuer("right"), jwxjwt.WithAudience(testAudience)
	validate := append(make([]jwxjwt.ValidateOption, 0, 8), option)
	parameterValidate := append(make([]jwxjwt.ValidateOption, 0, 8), parameterOption)
	opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.TokenValidationParameters.ValidIssuer = ""
		o.TokenValidationParameters.ValidateOptions = parameterValidate
		o.ValidateOptions = validate
	})
	parameters := opts.TokenValidationParameters
	optionsBefore, parametersBefore := *opts, *parameters
	right, wrong := issuedBy(t, key, "right"), issuedBy(t, key, "wrong")

	var group sync.WaitGroup
	for i := range 200 {
		group.Go(func() {
			token, want := right, true
			if i%2 == 1 {
				token, want = wrong, false
			}
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, discardLogger(), svcimpl.SystemClock{})
			if err := handler.Initialize(request, httptest.NewRecorder(), auth.NewScheme("shared", "handler")); err != nil {
				t.Error(err)
				return
			}
			result, err := handler.Authenticate()
			if err != nil || result.Succeeded() != want {
				t.Errorf("request %d: succeeded = %v, want %v (error %v)", i, result.Succeeded(), want, err)
			}
		})
	}
	group.Wait()

	require.Same(t, parameters, opts.TokenValidationParameters)
	require.True(t, reflect.DeepEqual(optionsBefore.ValidateOptions, opts.ValidateOptions))
	require.True(t, reflect.DeepEqual(parametersBefore.ValidateOptions, parameters.ValidateOptions))
	for _, spare := range [][]jwxjwt.ValidateOption{validate, parameterValidate} {
		for _, entry := range spare[1:cap(spare)] {
			require.Nil(t, entry)
		}
	}
}

func TestEventsReceiveEffectiveOptions(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	events := jwt.NewEvents()
	var received []*jwt.Options
	events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
		received = append(received, ctx.Options)
		ctx.Options.ValidateOptions = nil
		return nil
	}
	events.OnAuthenticationFailed = func(ctx *jwt.FailedContext) error {
		received = append(received, ctx.Options)
		return nil
	}
	opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.TokenValidationParameters.ValidIssuer = ""
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithIssuer("right")}
	})
	opts.SetEvents(events)

	for range 2 {
		received = nil
		require.False(t, accepts(t, opts, issuedBy(t, key, "wrong")))
		require.Len(t, received, 2)
		require.NotSame(t, opts, received[0])
		require.Same(t, received[0], received[1])
		require.Len(t, received[0].TokenValidationParameters.ValidateOptions, 1)
		require.Len(t, opts.ValidateOptions, 1, "the shared options are unchanged")
	}
}

func TestValidateOptionsReachCustomValidators(t *testing.T) {
	t.Parallel()
	recorder := &parameterRecorder{}
	first, second := jwxjwt.WithIssuer("right"), jwxjwt.WithAudience("mine")
	opts := newTestOptions(t, nil, func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{recorder}
		o.ValidateOptions = []jwxjwt.ValidateOption{first}
		o.TokenValidationParameters.ValidateOptions = []jwxjwt.ValidateOption{second}
	})
	require.False(t, accepts(t, opts, "token"))
	require.Equal(t, testIssuer, recorder.received.ValidIssuer)
	require.Equal(t, []jwxjwt.ValidateOption{first, second}, recorder.received.ValidateOptions)
}

func TestValidateOptionsChallengeDescription(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	refuse := jwxjwt.ValidatorFunc(func(_ context.Context, _ jwxjwt.Token) error { return errors.New("internal detail") })
	for name, tc := range map[string]struct {
		option jwxjwt.ValidateOption
		want   string
	}{
		"issuer":   {jwxjwt.WithIssuer("right"), `Bearer error="invalid_token", error_description="The token issuer is invalid"`},
		"audience": {jwxjwt.WithAudience("mine"), `Bearer error="invalid_token", error_description="The token audience is invalid"`},
		"other":    {jwxjwt.WithValidator(refuse), `Bearer error="invalid_token"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.IncludeBearerChallenge = true
				o.TokenValidationParameters.ValidIssuer = ""
				o.TokenValidationParameters.ValidAudience = ""
				o.TokenValidationParameters.ValidTypes = []string{"JWT"}
				o.ValidateOptions = []jwxjwt.ValidateOption{tc.option}
			})
			response := challengeOnce(t, opts, "Bearer "+signToken(t, key, nil))
			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Equal(t, []string{tc.want}, response.Header().Values("WWW-Authenticate"))
			require.Empty(t, response.Body.String())
		})
	}
}

// logRecords collects what a handler logs.
type logRecords struct {
	buffer lockedBuffer
	level  slog.LevelVar
}

func (l *logRecords) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(&l.buffer, &slog.HandlerOptions{Level: &l.level}))
}

func (l *logRecords) initialize(t *testing.T, opts *jwt.Options, scheme string) {
	t.Helper()
	initializeHandler(t, opts, scheme, l.logger())
}

func initializeHandler(t *testing.T, opts *jwt.Options, scheme string, logger *slog.Logger) {
	t.Helper()
	handler := jwt.NewHandler(staticOptionsMonitor{opts: opts}, logger, svcimpl.SystemClock{})
	if err := handler.Initialize(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), auth.NewScheme(scheme, "handler")); err != nil {
		t.Error(err)
	}
}

func (l *logRecords) all() []map[string]any {
	var records []map[string]any
	for line := range strings.Lines(l.buffer.String()) {
		record := map[string]any{}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			panic(err)
		}
		records = append(records, record)
	}
	return records
}

// count returns the number of warnings whose message contains part.
func (l *logRecords) count(part string) int {
	found := 0
	for _, record := range l.all() {
		if record["level"] == "WARN" && strings.Contains(record["msg"].(string), part) {
			found++
		}
	}
	return found
}

var schemeCount atomic.Int64

// uniqueScheme returns a scheme name no other test uses, because the number of
// reports is limited per scheme.
func uniqueScheme(t *testing.T) string {
	return fmt.Sprintf("%s-%d", t.Name(), schemeCount.Add(1))
}

func TestOptionsWithoutEffectAreReported(t *testing.T) {
	t.Parallel()
	setters := map[string]func(*jwt.Options){
		"Authority":                  func(o *jwt.Options) { o.Authority = "https://private-authority.example" },
		"MetadataAddress":            func(o *jwt.Options) { o.MetadataAddress = "https://private-metadata.example" },
		"RequireHttpsMetadata":       func(o *jwt.Options) { o.RequireHttpsMetadata = true },
		"BackchannelHttpHandler":     func(o *jwt.Options) { o.BackchannelHttpHandler = http.DefaultTransport },
		"RefreshOnIssuerKeyNotFound": func(o *jwt.Options) { o.RefreshOnIssuerKeyNotFound = true },
		"RefreshInterval":            func(o *jwt.Options) { o.RefreshInterval = 17 * time.Minute },
		"AutomaticRefreshInterval":   func(o *jwt.Options) { o.AutomaticRefreshInterval = 17 * time.Hour },
	}
	key := bearerKey(t)
	for name, set := range setters {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &logRecords{}
			scheme := uniqueScheme(t)
			logs.initialize(t, newTestOptions(t, keySet(t, key), set), scheme)
			records := logs.all()
			require.Len(t, records, 1)
			require.Equal(t, 1, logs.count(noEffectWarning))
			for _, value := range []string{"private-", "17", "true"} {
				require.NotContains(t, records[0]["msg"], value)
			}
			delete(records[0], "time")
			delete(records[0], "msg")
			require.Equal(t, map[string]any{"level": "WARN", "scheme": scheme, "options": name}, records[0])
		})
	}

	t.Run("all", func(t *testing.T) {
		t.Parallel()
		logs := &logRecords{}
		logs.initialize(t, newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
			for _, set := range setters {
				set(o)
			}
		}), uniqueScheme(t))
		require.Len(t, logs.all(), 1)
		for name := range setters {
			require.Contains(t, strings.Split(logs.all()[0]["options"].(string), ","), name)
		}
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		logs := &logRecords{}
		logs.level.Set(slog.LevelDebug)
		logs.initialize(t, newTestOptions(t, keySet(t, key), nil), uniqueScheme(t))
		logs.initialize(t, jwt.NewOptions(), uniqueScheme(t))
		require.Empty(t, logs.all())
	})

	t.Run("without a logger", func(t *testing.T) {
		t.Parallel()
		require.NotPanics(t, func() {
			initializeHandler(t, newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.Authority = "https://private-authority.example"
				o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithResetValidators(true)}
			}), uniqueScheme(t), nil)
		})
	})
}

func TestUncheckedIssuerIsReported(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	authority := func(o *jwt.Options) { o.Authority = "https://private-authority.example" }
	for name, tc := range map[string]struct {
		configure func(*jwt.Options)
		reported  int
	}{
		"authority":        {authority, 1},
		"metadata address": {func(o *jwt.Options) { o.MetadataAddress = "https://private-metadata.example" }, 1},
		"valid issuer": {func(o *jwt.Options) {
			authority(o)
			o.TokenValidationParameters.ValidIssuer = testIssuer
		}, 0},
		"no keys": {func(o *jwt.Options) {
			authority(o)
			o.TokenValidationParameters.Keys = nil
		}, 0},
		"empty key set": {func(o *jwt.Options) {
			authority(o)
			o.TokenValidationParameters.Keys = jwk.NewSet()
		}, 0},
		"no parameters": {func(o *jwt.Options) {
			authority(o)
			o.TokenValidationParameters = nil
		}, 0},
		"refresh interval only": {func(o *jwt.Options) { o.RefreshInterval = time.Hour }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &logRecords{}
			logs.initialize(t, newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.TokenValidationParameters.ValidIssuer = ""
				tc.configure(o)
			}), uniqueScheme(t))
			require.Equal(t, tc.reported, logs.count(uncheckedIssuerWarning))
			require.Equal(t, 1, logs.count(noEffectWarning))
			require.Len(t, logs.all(), 1+tc.reported)
			require.NotContains(t, logs.buffer.String(), "private-")
		})
	}
}

// reportingOptions are options every warning applies to.
func reportingOptions(t *testing.T, key jwk.Key) *jwt.Options {
	return newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
		o.Authority = "https://private-authority.example"
		o.TokenValidationParameters.ValidIssuer = ""
		o.ValidateOptions = []jwxjwt.ValidateOption{jwxjwt.WithResetValidators(true)}
	})
}

func TestWarningsAreLoggedOncePerOptions(t *testing.T) {
	t.Parallel()
	key := bearerKey(t)
	warnings := []string{noEffectWarning, uncheckedIssuerWarning, resetIgnoredWarning}
	requireEach := func(t *testing.T, logs *logRecords, want int) {
		t.Helper()
		for _, warning := range warnings {
			require.Equal(t, want, logs.count(warning), warning)
		}
	}

	t.Run("two options of one scheme", func(t *testing.T) {
		t.Parallel()
		logs, scheme := &logRecords{}, uniqueScheme(t)
		logger := logs.logger()
		first, second := reportingOptions(t, key), reportingOptions(t, key)
		second.RefreshInterval = time.Hour // tells the reports of the two apart
		var group sync.WaitGroup
		for range 200 {
			group.Go(func() { initializeHandler(t, first, scheme, logger) })
			group.Go(func() { initializeHandler(t, second, scheme, logger) })
		}
		group.Wait()
		requireEach(t, logs, 2)
		var named []any
		for _, record := range logs.all() {
			if options := record["options"]; options != nil {
				named = append(named, options)
			}
		}
		require.ElementsMatch(t, []any{"Authority", "Authority,RefreshInterval"}, named)
	})

	t.Run("new options for every request", func(t *testing.T) {
		t.Parallel()
		logs, scheme := &logRecords{}, uniqueScheme(t)
		var group sync.WaitGroup
		for range 100 {
			group.Go(func() { logs.initialize(t, reportingOptions(t, key), scheme) })
		}
		group.Wait()
		requireEach(t, logs, 16)
		logs.initialize(t, reportingOptions(t, key), uniqueScheme(t))
		requireEach(t, logs, 17)
	})

	t.Run("level above the warnings", func(t *testing.T) {
		t.Parallel()
		logs, scheme, opts := &logRecords{}, uniqueScheme(t), reportingOptions(t, key)
		logs.level.Set(slog.LevelError)
		for range 20 {
			logs.initialize(t, opts, scheme)
			logs.initialize(t, reportingOptions(t, key), scheme)
		}
		require.Empty(t, logs.all())
		logs.level.Set(slog.LevelWarn)
		for range 2 {
			logs.initialize(t, opts, scheme)
		}
		requireEach(t, logs, 1)
	})

	t.Run("options are not kept alive", func(t *testing.T) {
		t.Parallel()
		logs, scheme := &logRecords{}, uniqueScheme(t)
		instance := func() weak.Pointer[jwt.Options] {
			opts := reportingOptions(t, key)
			logs.initialize(t, opts, scheme)
			return weak.Make(opts)
		}()
		requireEach(t, logs, 1)
		for range 100 {
			if runtime.GC(); instance.Value() == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the options are still reachable")
	})
}
