// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// recordingRegistry forwards to an in-memory registry, or fails with err
// when set, and records every Register call.
type recordingRegistry struct {
	mu      sync.Mutex
	inner   *replay.MemoryRegistry
	err     error
	keys    []string
	expires []time.Time
}

func newRecordingRegistry() *recordingRegistry {
	return &recordingRegistry{inner: replay.NewMemoryRegistry()}
}

func (r *recordingRegistry) Register(ctx context.Context, key string, expiresAt time.Time) error {
	r.mu.Lock()
	r.keys = append(r.keys, key)
	r.expires = append(r.expires, expiresAt)
	r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	return r.inner.Register(ctx, key, expiresAt)
}

func (r *recordingRegistry) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	return r.inner.RemoveExpired(ctx, cutoff)
}

func (r *recordingRegistry) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.keys)
}

// withRegistry turns the replay check of the scene's decorator on.
func (s *cibaObjectScene) withRegistry(clock services.SystemClock, logger *slog.Logger) *recordingRegistry {
	registry := newRecordingRegistry()
	s.decorated.SetReplayRegistry(registry, clock, logger)
	return registry
}

func (s *cibaObjectScene) submit(requestObject string, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	values := url.Values{}
	if requestObject != "" {
		values.Set("request", requestObject)
	}
	return s.decorated.Validate(context.Background(), values, client)
}

func requireInvalidRequest(t *testing.T, result *validators_models.BackchannelAuthenticationRequestValidationResult) {
	t.Helper()
	if !errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) || result.Description != "" {
		t.Fatalf("error %v description %q; want invalid_request without a description", result.Error, result.Description)
	}
}

func TestBackchannelAuthenticationRequestObjectReplayRefused(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	registry := s.withRegistry(nil, nil)
	client := s.client(false)
	requestObject := s.signed(s.claims(nil))

	s.stored(s.submit(requestObject, client))
	requireInvalidRequest(t, s.submit(requestObject, client))
	// Another object with the same jti is a replay as well.
	requireInvalidRequest(t, s.submit(s.signed(s.claims(map[string]any{"login_hint": "carol"})), client))
	if s.counting.calls != 1 {
		t.Fatalf("inner validator called %d times, want 1", s.counting.calls)
	}
	if registry.calls() != 3 {
		t.Fatalf("registry called %d times, want 3", registry.calls())
	}
	want, err := replay.Key(replay.PurposeCIBARequestObject(), cibaObjectClientId, "jti-1")
	if err != nil {
		t.Fatal(err)
	}
	if registry.keys[0] != want {
		t.Fatalf("registered key %q, want the CIBA request object key of the client", registry.keys[0])
	}
	// A fresh jti is accepted.
	s.stored(s.submit(s.signed(s.claims(map[string]any{"jti": "jti-2"})), client))
}

func TestBackchannelAuthenticationRequestObjectReplayPerClient(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	s.withRegistry(nil, nil)
	other := s.client(false)
	other.ClientId = "other-client"

	s.stored(s.submit(s.signed(s.claims(nil)), s.client(false)))
	s.stored(s.submit(s.signed(s.claims(map[string]any{"iss": "other-client"})), other))
	if s.counting.calls != 2 {
		t.Fatalf("inner validator called %d times, want 2", s.counting.calls)
	}
}

func TestBackchannelAuthenticationRequestObjectWithoutRegistry(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	client := s.client(false)
	requestObject := s.signed(s.claims(nil))
	s.stored(s.submit(requestObject, client))
	s.stored(s.submit(requestObject, client))
	if s.decorated.ReplayRegistry() != nil {
		t.Fatal("decorator holds a registry")
	}

	// A nil registry turns a set check off again.
	registry := s.withRegistry(nil, nil)
	s.decorated.SetReplayRegistry(nil, nil, nil)
	s.stored(s.submit(requestObject, client))
	s.stored(s.submit(requestObject, client))
	if registry.calls() != 0 {
		t.Fatalf("registry called %d times after the check was turned off", registry.calls())
	}
}

func TestRequestObjectInstant(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		seconds float64
		want    time.Time
		ok      bool
	}{
		{name: "fractional", seconds: 1700000000.25, want: time.Unix(1700000000, 250_000_000), ok: true},
		{name: "beyond year 9999", seconds: 1e300, want: time.Unix(maxRequestObjectInstant, 0), ok: true},
		{name: "NaN", seconds: math.NaN()},
		{name: "+Inf", seconds: math.Inf(1)},
		{name: "-Inf", seconds: math.Inf(-1)},
	}
	for _, tc := range cases {
		got, ok := requestObjectInstant(tc.seconds)
		if ok != tc.ok || (ok && !got.Equal(tc.want)) {
			t.Fatalf("%s: requestObjectInstant(%v) = %v, %v; want %v, %v", tc.name, tc.seconds, got, ok, tc.want, tc.ok)
		}
	}
}

func TestBackchannelAuthenticationRequestObjectRegistryFailure(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	var logs bytes.Buffer
	registry := s.withRegistry(nil, slog.New(slog.NewTextHandler(&logs, nil)))
	registry.err = errors.New("registry down for key secret-key-text")

	result := s.submit(s.signed(s.claims(map[string]any{"jti": "jti-secret"})), s.client(false))
	if !errors.Is(result.Error, validators.ErrRequestObjectReplayUnavailable) || result.Description != "" {
		t.Fatalf("error %v description %q; want ErrRequestObjectReplayUnavailable", result.Error, result.Description)
	}
	if errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) {
		t.Fatal("registry failure reported as invalid_request")
	}
	if strings.Contains(result.Error.Error(), "secret-key-text") {
		t.Fatalf("error %q repeats the registry error", result.Error)
	}
	if s.counting.calls != 0 {
		t.Fatalf("inner validator called %d times", s.counting.calls)
	}
	text := logs.String()
	if !strings.Contains(text, "client_id="+cibaObjectClientId) || !strings.Contains(text, "error_type=*errors.errorString") {
		t.Fatalf("log %q lacks the client id or the error type", text)
	}
	if strings.Contains(text, "secret-key-text") || strings.Contains(text, "jti-secret") || strings.Contains(text, registry.keys[0]) {
		t.Fatalf("log %q carries the error text, the jti or the key", text)
	}
}

func TestBackchannelAuthenticationRequestObjectInvalidNotRegistered(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	registry := s.withRegistry(nil, nil)
	cases := map[string]string{
		"bad signature":       s.hmacSigned("RS256", s.claims(nil)),
		"missing exp":         s.signed(s.claims(map[string]any{"exp": nil})),
		"jti not a string":    s.signed(s.claims(map[string]any{"jti": 7})),
		"empty jti":           s.signed(s.claims(map[string]any{"jti": ""})),
		"claim is an object":  s.signed(s.claims(map[string]any{"login_hint": map[string]any{}})),
		"null claim":          s.signed(s.claims(map[string]any{"user_code": jsonNull{}})),
		"carries request_uri": s.signed(s.claims(map[string]any{"request_uri": "https://client/request.jwt"})),
	}
	for name, requestObject := range cases {
		requireInvalidRequest(t, s.submit(requestObject, s.client(false)))
		if registry.calls() != 0 {
			t.Fatalf("%s: registry called %d times", name, registry.calls())
		}
	}
	if s.counting.calls != 0 {
		t.Fatalf("inner validator called %d times", s.counting.calls)
	}
}

// jsonNull marshals to the JSON literal null.
type jsonNull struct{}

func (jsonNull) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

func TestBackchannelAuthenticationRequestObjectRecordExpiry(t *testing.T) {
	t.Parallel()
	base := time.Now().Truncate(time.Second)
	cases := []struct {
		name string
		skew time.Duration
		exp  any
		want time.Time
	}{
		{name: "exp ahead", skew: 2 * time.Minute, exp: base.Add(time.Minute).Unix(), want: base.Add(3 * time.Minute)},
		{name: "fractional exp", skew: time.Minute, exp: float64(base.Add(time.Minute).Unix()) + 0.5, want: base.Add(2*time.Minute + 500*time.Millisecond)},
		{name: "exp passed within the skew", skew: 2 * time.Minute, exp: base.Add(-30 * time.Second).Unix(), want: base.Add(2 * time.Minute)},
		{name: "negative skew counts as zero", skew: -time.Minute, exp: base.Add(time.Minute).Unix(), want: base.Add(time.Minute)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newCIBAObjectScene(t)
			s.options.JwtRequestClockSkew = tc.skew
			registry := s.withRegistry(&cibaTestClock{now: base}, nil)
			s.stored(s.submit(s.signed(s.claims(map[string]any{"exp": tc.exp})), s.client(false)))
			if registry.calls() != 1 || !registry.expires[0].Equal(tc.want) {
				t.Fatalf("registered until %v, want %v", registry.expires, tc.want)
			}
		})
	}
}

func TestBackchannelAuthenticationRequestObjectRequired(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	flagged := s.client(false)
	flagged.RequireRequestObject = true

	result := s.decorated.Validate(context.Background(), url.Values{"scope": {"openid api"}, "login_hint": {"bob"}}, flagged)
	requireInvalidRequest(t, result)
	if s.counting.calls != 0 {
		t.Fatalf("inner validator called %d times", s.counting.calls)
	}

	stored := s.stored(s.submit(s.signed(s.claims(nil)), flagged))
	if stored.SubjectId != "alice" {
		t.Fatalf("stored subject %q, want the object's", stored.SubjectId)
	}

	plain := s.client(false)
	s.stored(s.decorated.Validate(context.Background(), url.Values{"scope": {"openid api"}, "login_hint": {"bob"}}, plain))
	if s.counting.calls != 2 {
		t.Fatalf("inner validator called %d times, want 2", s.counting.calls)
	}
}
