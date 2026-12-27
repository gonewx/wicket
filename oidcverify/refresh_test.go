// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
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

	mu sync.Mutex
	// set is encoded as the body of the response.
	set    any
	header http.Header
	status int
	// held is closed to let the requests that arrived meanwhile go on; nil if
	// requests are answered at once.
	held  chan struct{}
	times []time.Time
}

func newScriptedJWKS(t *testing.T, set any) *scriptedJWKS {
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

func (s *scriptedJWKS) publish(set any) {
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

// verifyLater runs Verify in a goroutine and hands its result over.
func verifyLater(ctx context.Context, v Verifier, token string) <-chan error {
	res := make(chan error, 1)
	go func() {
		_, err := v.Verify(ctx, token)
		res <- err
	}()
	return res
}

// returned lets everything under way in the bubble come to a halt and returns
// the result of verifyLater, which must have arrived without time passing.
func returned(t *testing.T, res <-chan error) error {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-res:
		return err
	default:
		t.Fatal("Verify has not returned")
		return nil
	}
}

func expectWaiting(t *testing.T, waiting ...<-chan error) {
	t.Helper()
	synctest.Wait()
	for i, res := range waiting {
		select {
		case err := <-res:
			t.Fatalf("Verify %d returned before the fetch ended: %v", i, err)
		default:
		}
	}
}

// After a change of keys, all logins with the new key wait for the one refresh,
// also when the caller that started it goes away.
func TestConcurrentVerifiesShareARefresh(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signToken(t, nil)
		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))
		jwks.hold()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		starter := verifyLater(ctx, v, token)
		jwks.expectRequests(t, 2)
		var waiting, unknown []<-chan error
		for i := range 50 {
			if i%5 == 0 {
				random := rotated.signTokenWithKid(t, fmt.Sprintf("random-kid-%d", i), nil)
				unknown = append(unknown, verifyLater(context.Background(), v, random))
				continue
			}
			waiting = append(waiting, verifyLater(context.Background(), v, token))
		}
		expectWaiting(t, starter)
		expectWaiting(t, waiting...)

		cancel()
		if err := returned(t, starter); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, context.Canceled) {
			t.Errorf("Verify of the cancelled caller = %v, want ErrKeyNotFound and context.Canceled", err)
		}
		expectWaiting(t, waiting...)

		jwks.release()
		for i, res := range waiting {
			if err := returned(t, res); err != nil {
				t.Errorf("Verify %d with the new key: %v", i, err)
			}
		}
		for i, res := range unknown {
			if err := returned(t, res); !errors.Is(err, ErrKeyNotFound) {
				t.Errorf("Verify %d with a random kid = %v, want ErrKeyNotFound", i, err)
			}
		}
		if len(waiting) != 40 || len(unknown) != 10 {
			t.Fatalf("%d and %d callers, want 40 and 10", len(waiting), len(unknown))
		}
		jwks.expectRequests(t, 2)
	})
}

// A caller that gives up is let go at once, whether it started the refresh or
// joined it.
func TestCancelledCallersLeaveASharedRefresh(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signToken(t, nil)
		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))
		jwks.hold()

		starter := verifyLater(context.Background(), v, token)
		jwks.expectRequests(t, 2)
		ctx, cancel := context.WithCancel(context.Background())
		joined := verifyLater(ctx, v, token)
		expectWaiting(t, starter, joined)
		cancel()
		if err := returned(t, joined); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, context.Canceled) {
			t.Errorf("Verify of the cancelled caller = %v, want ErrKeyNotFound and context.Canceled", err)
		}
		expectWaiting(t, starter)
		jwks.release()
		if err := returned(t, starter); err != nil {
			t.Errorf("Verify of the other caller: %v", err)
		}
		jwks.expectRequests(t, 2)
	})
}

// The key of a caller that joined a refresh may have been published after the
// response, so its kid does not count as confirmed absent.
func TestJoiningARefreshDoesNotRecordTheKid(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signToken(t, nil)
		jwks.hold()
		starter := verifyLater(context.Background(), v, env.signTokenWithKid(t, "unknown-kid", nil))
		jwks.expectRequests(t, 2)
		joined := verifyLater(context.Background(), v, token)
		expectWaiting(t, starter, joined)
		jwks.release()
		for _, res := range []<-chan error{starter, joined} {
			if err := returned(t, res); !errors.Is(err, ErrKeyNotFound) {
				t.Errorf("Verify = %v, want ErrKeyNotFound", err)
			}
		}

		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown))
		expectVerified(t, v, token)
		jwks.expectRequests(t, 3)
	})
}

// A refresh made for an unknown kid holds up no token whose key is known.
func TestKnownKeysDoNotWaitForAForcedRefresh(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		token := env.signToken(t, nil)
		jwks.hold()
		unknown := verifyLater(context.Background(), v, env.signTokenWithKid(t, "unknown-kid", nil))
		jwks.expectRequests(t, 2)

		started := time.Now()
		if err := returned(t, verifyLater(context.Background(), v, token)); err != nil {
			t.Errorf("Verify with a known key: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := returned(t, verifyLater(ctx, v, token)); err != nil {
			t.Errorf("Verify with a known key and a deadline: %v", err)
		}
		if waited := time.Since(started); waited != 0 {
			t.Errorf("tokens with a known key waited %v", waited)
		}
		// Not even when the background refresh is overdue as well.
		makeOverdue(v, 2*time.Minute)
		if err := returned(t, verifyLater(context.Background(), v, token)); err != nil {
			t.Errorf("Verify with a known key and an overdue refresh: %v", err)
		}
		expectWaiting(t, unknown)
		jwks.expectRequests(t, 2)
	})
}

func TestUnknownKidsFetchAtMostOncePerCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		flood := func(name string, n int) {
			t.Helper()
			var waiting []<-chan error
			for i := range n {
				token := env.signTokenWithKid(t, fmt.Sprintf("%s-%d", name, i), nil)
				waiting = append(waiting, verifyLater(context.Background(), v, token))
			}
			for _, res := range waiting {
				if err := returned(t, res); !errors.Is(err, ErrKeyNotFound) {
					t.Fatalf("Verify = %v, want ErrKeyNotFound", err)
				}
			}
		}

		flood("first", 1)
		jwks.expectRequests(t, 2)
		flood("cooldown", 200)
		jwks.expectRequests(t, 2)
		for period := range 10 {
			env.clock.SetNow(env.fixedNow.Add(time.Duration(period+1) * forcedRefreshCooldown))
			flood(fmt.Sprintf("period-%d", period), 20)
			jwks.expectRequests(t, 3+period)
		}
	})
}

// A key that a background refresh brings during the cooldown is used, also by a
// caller that read the key set just before.
func TestVerifyFindsAKeyFetchedDuringTheCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid", nil))
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signToken(t, nil)
		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))
		expectKeyNotFound(t, v, token)
		jwks.expectRequests(t, 2)

		synctest.Sleep(withdrawnAfter)
		jwks.expectRequests(t, 3)
		expectVerified(t, v, token)
		set, err := v.refreshForMissingKid(context.Background(), rotated.kid, false)
		if err != nil {
			t.Fatalf("a caller that read the key set before the refresh: %v", err)
		}
		if _, found := set.LookupKeyID(rotated.kid); !found {
			t.Error("the key set lacks the new key")
		}
		jwks.expectRequests(t, 3)
	})
}

// A provider that signs with a key before it publishes it has the kid recorded
// as absent, for missingKidTTL.
func TestNewKeySignedBeforeItIsPublished(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		rotated := rotatedEnv(t, env, "rotated-kid")
		token := rotated.signToken(t, nil)
		expectKeyNotFound(t, v, token)
		jwks.publish(publicSetFor(t, rotated.privKey, rotated.kid))

		env.clock.SetNow(env.fixedNow.Add(119 * time.Second))
		expectKeyNotFound(t, v, token)
		jwks.expectRequests(t, 2)
		env.clock.SetNow(env.fixedNow.Add(120 * time.Second))
		expectVerified(t, v, token)
		jwks.expectRequests(t, 3)
	})
}

// Closing ends every wait for a shared refresh. The bubble fails the test when a
// goroutine is left.
func TestCloseEndsWaitingVerifies(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		jwks.hold()
		var waiting []<-chan error
		for i := range 10 {
			token := env.signTokenWithKid(t, fmt.Sprintf("unknown-kid-%d", i), nil)
			waiting = append(waiting, verifyLater(context.Background(), v, token))
		}
		expectWaiting(t, waiting...)
		jwks.expectRequests(t, 2)

		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for i, res := range waiting {
			if err := returned(t, res); !errors.Is(err, ErrVerifierClosed) {
				t.Errorf("Verify %d = %v, want ErrVerifierClosed", i, err)
			}
		}
	})
}

// A verifier closed while Verify is between reading the key set and looking at
// the cooldown must not leave it waiting: a closed cache answers nothing.
func TestCloseBeforeTheCooldownIsCheckedDoesNotBlock(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, _ := newScriptedVerifier(t, env)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid", nil))
		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		res := make(chan error, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			_, err := v.refreshForMissingKid(ctx, "other-kid", false)
			res <- err
		}()
		synctest.Wait()
		select {
		case err := <-res:
			if !errors.Is(err, ErrKeyNotFound) {
				t.Errorf("error = %v, want ErrKeyNotFound", err)
			}
		default:
			t.Error("the call waits for the closed cache")
		}
	})
}

// bubbleGoroutines returns how many goroutines the bubble of the caller has, once
// all of them wait. Unlike runtime.NumGoroutine it leaves out those of the test
// binary and of other tests, which come and go at any time.
func bubbleGoroutines(t *testing.T) int {
	t.Helper()
	synctest.Wait()
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		if n < len(stacks) {
			stacks = stacks[:n]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	// The caller comes first. The header of a goroutine ends in its bubble.
	bubble := regexp.MustCompile(`^goroutine \d+ .*(, synctest bubble \d+)\]:`).FindSubmatch(stacks)
	if bubble == nil {
		t.Fatalf("no bubble in the stack of the test: %.200s", stacks)
	}
	return bytes.Count(stacks, append(bubble[1], "]:\n"...))
}

// The goroutine of a refresh ends with it.
func TestRefreshesLeaveNoGoroutineBehind(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		refresh := func(period int) {
			t.Helper()
			env.clock.SetNow(env.fixedNow.Add(time.Duration(period) * forcedRefreshCooldown))
			expectKeyNotFound(t, v, env.signTokenWithKid(t, fmt.Sprintf("unknown-kid-%d", period), nil))
			synctest.Sleep(time.Second)
		}
		refresh(0)
		before := bubbleGoroutines(t)
		for period := range 20 {
			refresh(period + 1)
		}
		jwks.expectRequests(t, 22)
		if after := bubbleGoroutines(t); after != before {
			t.Errorf("goroutines went from %d to %d in 20 refreshes", before, after)
		}
	})
}

// makeOverdue has the background refresh of v due by ago in the past, as after
// the process was suspended.
func makeOverdue(v *verifier, ago time.Duration) {
	v.resource.SetNext(time.Now().Add(-ago))
}

// After the process was suspended, the first Verify fetches the keys again and
// judges by the new ones.
func TestVerifyRefreshesAnOverdueKeySet(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		ago     time.Duration
		refresh bool
	}{
		"due in 2 minutes":  {ago: -2 * time.Minute},
		"due a moment ago":  {ago: 30 * time.Second},
		"due 2 minutes ago": {ago: 2 * time.Minute, refresh: true},
		"due 8 hours ago":   {ago: 8 * time.Hour, refresh: true},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				v, jwks := newScriptedVerifier(t, env)
				jwks.publish(rotatedEnvSet(t, env))
				makeOverdue(v, tc.ago)

				err := returned(t, verifyLater(context.Background(), v, env.signToken(t, nil)))
				if !tc.refresh {
					if err != nil {
						t.Fatalf("Verify: %v", err)
					}
					jwks.expectRequests(t, 1)
					return
				}
				if !errors.Is(err, ErrKeyNotFound) {
					t.Fatalf("Verify with a withdrawn key = %v, want ErrKeyNotFound", err)
				}
				jwks.expectRequests(t, 2)
			})
		})
	}

	// The due time the cache sets while it fetches.
	t.Run("being fetched", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, jwks := newScriptedVerifier(t, env)
			v.resource.SetNext(time.Unix(0, 0))
			expectVerified(t, v, env.signToken(t, nil))
			jwks.expectRequests(t, 1)
		})
	})

	t.Run("callers arriving one after the other", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, jwks := newScriptedVerifier(t, env)
			token := env.signToken(t, nil)
			jwks.publish(rotatedEnvSet(t, env))
			jwks.hold()
			makeOverdue(v, 2*time.Minute)

			var waiting []<-chan error
			for range 20 {
				waiting = append(waiting, verifyLater(context.Background(), v, token))
				synctest.Sleep(50 * time.Millisecond)
			}
			expectWaiting(t, waiting...)
			jwks.release()
			for i, res := range waiting {
				if err := returned(t, res); !errors.Is(err, ErrKeyNotFound) {
					t.Errorf("Verify %d with a withdrawn key = %v, want ErrKeyNotFound", i, err)
				}
			}
			jwks.expectRequests(t, 2)
		})
	})

	t.Run("provider unavailable", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, jwks := newScriptedVerifier(t, env)
			token := env.signToken(t, nil)
			jwks.answer(http.StatusServiceUnavailable)
			jwks.publish(rotatedEnvSet(t, env))
			makeOverdue(v, 2*time.Minute)
			for range 5 {
				if err := returned(t, verifyLater(context.Background(), v, token)); err != nil {
					t.Errorf("Verify: %v", err)
				}
			}
			jwks.expectRequests(t, 2)
		})
	})
}

// An overdue refresh the provider does not answer delays tokens whose key is
// known, for a moment, and fails none of them.
func TestOverdueRefreshDoesNotFailKnownKeys(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		deadline, want time.Duration
	}{
		"no deadline":        {want: 2 * time.Second},
		"deadline 3 seconds": {deadline: 3 * time.Second, want: 1500 * time.Millisecond},
		"deadline 1 second":  {deadline: time.Second, want: 500 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				v, jwks := newScriptedVerifier(t, env)
				token := env.signToken(t, nil)
				jwks.hold()
				makeOverdue(v, 2*time.Minute)

				started := time.Now()
				ctx := context.Background()
				if tc.deadline > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.deadline)
					defer cancel()
				}
				if _, err := v.Verify(ctx, token); err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if got := time.Since(started); got != tc.want {
					t.Errorf("Verify took %v, want %v", got, tc.want)
				}

				// The wait counts from the start of the fetch.
				expectVerified(t, v, token)
				if got := time.Since(started); got != jwksOverdueWait {
					t.Errorf("a later Verify returned %v after the start of the fetch, want %v", got, jwksOverdueWait)
				}
				expectVerified(t, v, token)
				if got := time.Since(started); got != jwksOverdueWait {
					t.Errorf("a Verify after the wait returned %v after the start of the fetch, want %v", got, jwksOverdueWait)
				}
				jwks.expectRequests(t, 2)

				// The fetch goes on in the background.
				jwks.publish(rotatedEnvSet(t, env))
				jwks.release()
				synctest.Wait()
				expectKeyNotFound(t, v, token)
				jwks.expectRequests(t, 2)
			})
		})
	}
}

// Waiting for an overdue refresh ends with the context of the caller and with
// the verifier.
func TestOverdueRefreshWaitEndsWithTheCaller(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		token := env.signToken(t, nil)
		jwks.hold()
		makeOverdue(v, 2*time.Minute)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cancelled := verifyLater(ctx, v, token)
		other := verifyLater(context.Background(), v, token)
		expectWaiting(t, cancelled, other)
		cancel()
		if err := returned(t, cancelled); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, context.Canceled) {
			t.Errorf("Verify of the cancelled caller = %v, want ErrKeyNotFound and context.Canceled", err)
		}
		expectWaiting(t, other)
		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := returned(t, other); !errors.Is(err, ErrVerifierClosed) {
			t.Errorf("Verify = %v, want ErrVerifierClosed", err)
		}
		jwks.expectRequests(t, 2)
	})
}

// An overdue refresh and one made for an unknown kid share the cooldown.
func TestOverdueRefreshSharesTheCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		token := env.signToken(t, nil)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid", nil))
		jwks.expectRequests(t, 2)

		makeOverdue(v, 2*time.Minute)
		expectVerified(t, v, token)
		jwks.expectRequests(t, 2)
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown))
		expectVerified(t, v, token)
		jwks.expectRequests(t, 3)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "other-kid", nil))
		jwks.expectRequests(t, 3)
	})
}
