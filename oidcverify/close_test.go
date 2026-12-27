// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// Close may be called at any moment of a Verify. A shut down cache can answer a
// request under way with nothing, which the library behind it takes for a result
// and panics; in a goroutine of the verifier that would end the process. Such a
// moment comes about by chance only, hence the many rounds in real time.
func TestCloseDuringVerify(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	document, err := json.Marshal(publicSetFor(t, env.privKey, env.kid))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(document)
	}))
	t.Cleanup(srv.Close)
	known, unknown := env.signToken(t, nil), env.signTokenWithKid(t, "unknown-kid", nil)

	const callers = 4
	for name, tc := range map[string]struct {
		token string
		// rounds are enough for the moment to come about in most runs.
		rounds int
		// warm has the key set fetched before the callers start.
		warm bool
		// want is what a Verify may return besides ErrVerifierClosed.
		want error
	}{
		"known kid":   {token: known, warm: true, rounds: 200},
		"unknown kid": {token: unknown, warm: true, rounds: 1500, want: ErrKeyNotFound},
		"cold start":  {token: known, rounds: 1500},
	} {
		t.Run(name, func(t *testing.T) {
			for round := range tc.rounds {
				opened, err := newVerifier(context.Background(),
					ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: srv.URL}, env.clock, &http.Client{})
				if err != nil {
					t.Fatalf("newVerifier: %v", err)
				}
				v := opened.(*verifier)
				if tc.warm {
					expectVerified(t, v, known)
				}

				var wg sync.WaitGroup
				for range callers {
					wg.Go(func() {
						defer func() {
							if r := recover(); r != nil {
								t.Errorf("round %d: Verify panicked: %v", round, r)
							}
						}()
						for {
							_, err := v.Verify(context.Background(), tc.token)
							if errors.Is(err, ErrVerifierClosed) {
								return
							}
							if !errors.Is(err, tc.want) {
								t.Errorf("round %d: Verify = %v, want %v or ErrVerifierClosed", round, err, tc.want)
								return
							}
						}
					})
				}
				time.Sleep(time.Duration(round%13) * 50 * time.Microsecond)
				if err := v.Close(); err != nil {
					t.Fatalf("round %d: Close: %v", round, err)
				}
				wg.Wait()
				if t.Failed() {
					return
				}
			}
		})
	}
}

// Only the failed type assertion of a closed cache becomes an error. Any other
// panic, and that one while the verifier is open, must stay a panic.
func TestOnlyThePanicOfAClosedCacheIsRecovered(t *testing.T) {
	t.Parallel()

	assertion := func() {
		var resource any
		_ = resource.(*verifier)
	}
	other := func() { panic("other") }
	for name, tc := range map[string]struct {
		closed    bool
		fails     func()
		recovered bool
	}{
		"closed, type assertion": {closed: true, fails: assertion, recovered: true},
		"closed, other panic":    {closed: true, fails: other},
		"open, type assertion":   {fails: assertion},
		"open, other panic":      {fails: other},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lifetime, end := context.WithCancel(context.Background())
			defer end()
			if tc.closed {
				end()
			}
			v := &verifier{lifetime: lifetime}

			var err error
			got := func() (got any) {
				defer func() { got = recover() }()
				_, err = func() (set jwk.Set, err error) {
					defer v.recoverFromClosedCache(&set, &err)
					tc.fails()
					return nil, nil
				}()
				return nil
			}()
			if tc.recovered {
				if got != nil || !errors.Is(err, ErrVerifierClosed) {
					t.Errorf("panic %v and error %v, want ErrVerifierClosed", got, err)
				}
				return
			}
			if _, isAssertion := got.(*runtime.TypeAssertionError); got != "other" && !isAssertion {
				t.Errorf("panic = %v, want the original one", got)
			}
		})
	}
}
