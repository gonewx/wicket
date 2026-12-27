// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/wicket/test/common"
)

// A verifier closed during a Verify answers that it is closed, whatever else
// makes the call fail, unless the caller has given up as well. The first
// reading of the clock comes after Verify has seen the verifier open and before
// it looks at the cooldown, so closing there needs no luck.
func TestCloseDuringTheCooldownIsReported(t *testing.T) {
	t.Parallel()

	// Each returns a verifier that is cooling down and a token it then refuses.
	missingKid := func(t *testing.T, env *testEnv) (*verifier, string) {
		v, _ := newScriptedVerifier(t, env)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid", nil))
		return v, env.signTokenWithKid(t, "other-kid", nil)
	}
	noKeySet := func(t *testing.T, env *testEnv) (*verifier, string) {
		jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
		jwks.answer(http.StatusServiceUnavailable)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		synctest.Sleep(time.Second)
		token := env.signToken(t, nil)
		expectKeyNotFound(t, v, token)
		return v.(*verifier), token
	}

	for name, tc := range map[string]struct {
		cooling func(*testing.T, *testEnv) (*verifier, string)
		cancel  bool
		want    []error
	}{
		"unknown kid":                  {cooling: missingKid, want: []error{ErrVerifierClosed}},
		"no key set":                   {cooling: noKeySet, want: []error{ErrVerifierClosed}},
		"unknown kid, caller gives up": {cooling: missingKid, cancel: true, want: []error{ErrKeyNotFound}},
		"no key set, caller gives up":  {cooling: noKeySet, cancel: true, want: []error{ErrKeyNotFound, ErrKeysUnavailable}},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				v, token := tc.cooling(t, env)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var once sync.Once
				clock := common.NewStubClock()
				clock.NowFunc = func() time.Time {
					once.Do(func() {
						if tc.cancel {
							cancel()
						}
						if err := v.Close(); err != nil {
							t.Errorf("Close: %v", err)
						}
					})
					return env.clock.Now()
				}
				v.clock = clock

				_, err := v.Verify(ctx, token)
				if v.lifetime.Err() == nil {
					t.Fatal("Verify did not read the clock")
				}
				expectExactly(t, err, availabilityErrors, tc.want...)
			})
		})
	}
}
