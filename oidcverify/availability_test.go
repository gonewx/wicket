// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

var availabilityErrors = []error{ErrKeyNotFound, ErrKeysUnavailable, ErrVerifierClosed, context.Canceled, context.DeadlineExceeded}

func verifyError(v Verifier, token string) error {
	_, err := v.Verify(context.Background(), token)
	return err
}

// A provider whose keys cannot be had is told apart from a token whose key it
// does not have, also while no new fetch is made.
func TestVerifyReportsUnavailableKeys(t *testing.T) {
	expect := func(t *testing.T, v Verifier, token string, want ...error) {
		t.Helper()
		expectExactly(t, verifyError(v, token), availabilityErrors, want...)
	}

	t.Run("at the first login", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
			jwks.answer(http.StatusServiceUnavailable)
			v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
			synctest.Sleep(time.Second)
			token := env.signToken(t, nil)
			expect(t, v, token, ErrKeyNotFound, ErrKeysUnavailable)
			before := jwks.requests()
			expect(t, v, token, ErrKeyNotFound, ErrKeysUnavailable)
			jwks.expectRequests(t, before)
		})
	})

	t.Run("for a key not known yet", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, jwks := newScriptedVerifier(t, env)
			jwks.answer(http.StatusServiceUnavailable)
			expect(t, v, env.signTokenWithKid(t, "a", nil), ErrKeyNotFound, ErrKeysUnavailable)
			// Until the cooldown ends nobody knows that the provider has recovered.
			jwks.answer(http.StatusOK)
			expect(t, v, env.signTokenWithKid(t, "b", nil), ErrKeyNotFound, ErrKeysUnavailable)
			jwks.expectRequests(t, 2)
			expectVerified(t, v, env.signToken(t, nil))

			env.clock.SetNow(env.clock.Now().Add(forcedRefreshCooldown))
			for _, kid := range []string{"a", "b", "a"} {
				expect(t, v, env.signTokenWithKid(t, kid, nil), ErrKeyNotFound)
			}
			jwks.expectRequests(t, 3)
		})
	})

	t.Run("an answer that is no key set", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, jwks := newScriptedVerifier(t, env)
			jwks.publish("maintenance")
			expect(t, v, env.signTokenWithKid(t, "a", nil), ErrKeyNotFound, ErrKeysUnavailable)
		})
	})

	t.Run("no usable key", func(t *testing.T) {
		for name, keys := range map[string][]map[string]any{
			"no key":  nil,
			"only EC": {ecJWK(t, map[string]any{"kid": "ec"})},
		} {
			t.Run(name, func(t *testing.T) {
				inBubble(t, func(t *testing.T, env *testEnv) {
					v, _ := newVerifierForKeys(t, env, keys...)
					// The first one fetches, the second one is known to be absent,
					// the third one meets the cooldown.
					for _, kid := range []string{"a", "a", "b"} {
						expect(t, v, env.signTokenWithKid(t, kid, nil), ErrKeyNotFound, ErrKeysUnavailable)
					}
					expect(t, v, env.signTokenWithoutKid(t), ErrKeyNotFound, ErrKeysUnavailable)
				})
			})
		}
	})

	t.Run("no usable key at the first login", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			jwks := newScriptedJWKS(t, map[string]any{"keys": []any{}})
			jwks.answer(http.StatusServiceUnavailable)
			v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
			synctest.Sleep(time.Second)
			jwks.answer(http.StatusOK)
			expect(t, v, env.signToken(t, nil), ErrKeyNotFound, ErrKeysUnavailable)
			jwks.expectRequests(t, 2)
		})
	})

	t.Run("several usable keys and no kid", func(t *testing.T) {
		inBubble(t, func(t *testing.T, env *testEnv) {
			v, _ := newVerifierForKeys(t, env, publicJWK(t, env, map[string]any{"kid": "a"}), publicJWK(t, env, map[string]any{"kid": "b"}))
			expect(t, v, env.signTokenWithoutKid(t), ErrKeyNotFound)
		})
	})
}

// The end of the caller's own context says nothing about the provider; only the
// calls after the failed fetch can tell.
func TestVerifyKeepsTheContextError(t *testing.T) {
	cause := errors.New("the host's reason")
	for name, tc := range map[string]struct {
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		"deadline": {func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 300*time.Millisecond)
		}, context.DeadlineExceeded},
		"cancelled": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(time.Second, cancel)
			return ctx, cancel
		}, context.Canceled},
		"deadline with a cause": {func() (context.Context, context.CancelFunc) {
			return context.WithTimeoutCause(context.Background(), 300*time.Millisecond, cause)
		}, context.DeadlineExceeded},
		"cancelled with a cause": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancelCause(context.Background())
			time.AfterFunc(time.Second, func() { cancel(cause) })
			return ctx, func() { cancel(nil) }
		}, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, env *testEnv) {
				v, jwks := newScriptedVerifier(t, env)
				jwks.hold()
				ctx, cancel := tc.ctx()
				defer cancel()
				token := env.signTokenWithKid(t, "a", nil)
				_, err := v.Verify(ctx, token)
				expectExactly(t, err, availabilityErrors, ErrKeyNotFound, tc.want)

				synctest.Sleep(jwksHTTPTimeout + time.Second)
				expectExactly(t, verifyError(v, token), availabilityErrors, ErrKeyNotFound, ErrKeysUnavailable)
			})
		})
	}
}
