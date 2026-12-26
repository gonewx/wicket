// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// withdrawnAfter is how long after a fetch a withdrawn key may still be
// accepted: the interval, the granularity of the timer and one whole fetch.
const withdrawnAfter = 15*time.Minute + 11*time.Second

// scriptedJWKS is a JWKS endpoint whose answer can be changed at any time and
// that keeps the time of every request.
type scriptedJWKS struct {
	srv *httptest.Server

	mu     sync.Mutex
	set    jwk.Set
	header http.Header
	status int
	// held is closed to let the requests that arrived meanwhile go on; nil if
	// requests are answered at once.
	held  chan struct{}
	times []time.Time
}

func newScriptedJWKS(t *testing.T, set jwk.Set) *scriptedJWKS {
	t.Helper()
	s := &scriptedJWKS{set: set, status: http.StatusOK}
	s.srv = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.times = append(s.times, time.Now())
		held := s.held
		s.mu.Unlock()
		if held != nil {
			select {
			case <-held:
			case <-r.Context().Done():
				return
			}
		}
		s.mu.Lock()
		set, status := s.set, s.status
		for name, values := range s.header {
			w.Header()[name] = values
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(s.release) // runs before srv.Close
	return s
}

func (s *scriptedJWKS) publish(set jwk.Set) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set = set
}

func (s *scriptedJWKS) answer(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func (s *scriptedJWKS) setHeader(name, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.header = http.Header{}
	if name != "" {
		s.header.Set(name, value)
	}
}

// hold leaves requests unanswered until release.
func (s *scriptedJWKS) hold() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = make(chan struct{})
}

func (s *scriptedJWKS) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held != nil {
		close(s.held)
		s.held = nil
	}
}

func (s *scriptedJWKS) requestTimes() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.times...)
}

func (s *scriptedJWKS) requests() int { return len(s.requestTimes()) }

// expectRequests lets everything under way in the bubble come to a halt and
// fails unless want requests have arrived.
func (s *scriptedJWKS) expectRequests(t *testing.T, want int) {
	t.Helper()
	synctest.Wait()
	if got := s.requests(); got != want {
		t.Fatalf("JWKS requests = %d, want %d", got, want)
	}
}

// rotatedEnv is env after the provider changed its key.
func rotatedEnv(t *testing.T, env *testEnv, kid string) *testEnv {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return &testEnv{privKey: priv, kid: kid, clock: env.clock, fixedNow: env.fixedNow}
}

// newScriptedVerifier returns a verifier whose cache holds the key of env, and
// its endpoint, which has answered the one request of the registration.
func newScriptedVerifier(t *testing.T, env *testEnv) (*verifier, *scriptedJWKS) {
	t.Helper()
	jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
	v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
	synctest.Sleep(time.Second)
	jwks.expectRequests(t, 1)
	expectVerified(t, v, env.signToken(t, nil))
	jwks.expectRequests(t, 1)
	return v.(*verifier), jwks
}

func expectVerified(t *testing.T, v Verifier, token string) {
	t.Helper()
	result, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.Subject != testSubject {
		t.Fatalf("Subject = %q, want %q", result.Subject, testSubject)
	}
}

// The keys are fetched again every 15 minutes, whatever the provider says about
// caching, so a withdrawn key is not kept for longer.
func TestJWKSRefreshIgnoresCacheHeaders(t *testing.T) {
	t.Parallel()

	for name, header := range map[string][2]string{
		"no header":        {},
		"no-store":         {"Cache-Control", "no-store"},
		"max-age 1 minute": {"Cache-Control", "max-age=60"},
		"max-age 1 day":    {"Cache-Control", "max-age=86400"},
		"max-age 1 year":   {"Cache-Control", "max-age=31536000"},
		"expires in years": {"Expires", "Fri, 01 Jan 2100 00:00:00 GMT"},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
				jwks.setHeader(header[0], header[1])
				v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)

				synctest.Sleep(time.Hour + time.Minute)
				times := jwks.requestTimes()
				if len(times) != 5 {
					t.Fatalf("JWKS requests in an hour = %d, want the first and 4 more", len(times))
				}
				for i, at := range times[1:] {
					if got := at.Sub(times[i]); got < 15*time.Minute || got > 15*time.Minute+2*time.Second {
						t.Errorf("interval %d = %v, want 15 minutes", i, got)
					}
				}

				token := env.signToken(t, nil)
				expectVerified(t, v, token)
				jwks.publish(rotatedEnvSet(t, env))
				synctest.Sleep(withdrawnAfter)
				expectKeyNotFound(t, v, token)
			})
		})
	}
}

// rotatedEnvSet is a key set without the key of env.
func rotatedEnvSet(t *testing.T, env *testEnv) jwk.Set {
	t.Helper()
	rotated := rotatedEnv(t, env, "rotated-kid")
	return publicSetFor(t, rotated.privKey, rotated.kid)
}

// While the provider cannot be reached the keys fetched last stay in use, and
// the interval stays the same.
func TestCachedKeysOutliveAnOutage(t *testing.T) {
	t.Parallel()

	for name, outage := range map[string]func(*scriptedJWKS){
		"unavailable": func(s *scriptedJWKS) { s.answer(http.StatusServiceUnavailable) },
		"no answer":   func(s *scriptedJWKS) { s.hold() },
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
				jwks.setHeader("Cache-Control", "max-age=86400")
				v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
				synctest.Sleep(time.Second)
				token := env.signToken(t, nil)

				outage(jwks)
				jwks.publish(rotatedEnvSet(t, env))
				for range 48 {
					synctest.Sleep(time.Hour)
					expectVerified(t, v, token)
				}
				if got := jwks.requests(); got < 185 || got > 193 {
					t.Errorf("JWKS requests in 48 hours = %d, want one every 15 minutes", got)
				}

				jwks.answer(http.StatusOK)
				jwks.release()
				synctest.Sleep(withdrawnAfter)
				expectKeyNotFound(t, v, token)
			})
		})
	}
}
