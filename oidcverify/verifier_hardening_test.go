// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"
)

const hardeningTimeout = 10 * time.Second

// The context given to NewVerifier bounds the construction only.
func TestVerifyWorksAfterTheConstructionContextEnded(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	v, err := NewVerifier(ctx, ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: env.jwksSrv.URL}, env.clock)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	cancel()

	verifyCtx, stop := context.WithTimeout(context.Background(), hardeningTimeout)
	defer stop()
	if _, err := v.Verify(verifyCtx, env.signToken(t, nil)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// Closing a verifier stops its background work; Verify then fails at once.
func TestVerifyFailsAfterClose(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	token := env.signToken(t, nil)
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	closer, ok := v.(io.Closer)
	if !ok {
		t.Fatal("the verifier is no io.Closer")
	}
	for range 2 {
		if err := closer.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(context.Background(), token)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrVerifierClosed) {
			t.Fatalf("Verify after Close = %v, want ErrVerifierClosed", err)
		}
	case <-time.After(hardeningTimeout):
		t.Fatal("Verify hangs after Close")
	}
}

// Closing also ends a Verify that is waiting for the JWKS endpoint.
func TestCloseEndsAVerifyUnderWay(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	jwks := newGatedJWKS(t, publicSetFor(t, env.privKey, env.kid))
	v := env.newVerifier(t, ProviderConfig{JWKSURI: jwks.srv.URL})
	base := settleAfterRegistration(t, jwks.requests, jwks.settle)
	jwks.open()

	res, cancel := startCancellableVerify(v, env.signToken(t, nil))
	defer cancel()
	jwks.waitRequests(t, base+1, time.Now().Add(coldStartHoldBudget))
	go func() { _ = v.(io.Closer).Close() }()

	select {
	case err := <-res:
		if !errors.Is(err, ErrVerifierClosed) {
			t.Fatalf("Verify = %v, want ErrVerifierClosed", err)
		}
	case <-time.After(hardeningTimeout):
		t.Fatal("Verify hangs although the verifier was closed")
	}
	jwks.release()
}

// RFC 7517 section 5: a key of an unknown type does not spoil the key set.
func TestVerifyIgnoresKeysItDoesNotUnderstand(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	known, err := json.Marshal(publicSetFor(t, env.privKey, env.kid))
	if err != nil {
		t.Fatal(err)
	}
	document := strings.Replace(string(known), `"keys":[`,
		`"keys":[{"kty":"AKP","alg":"ML-DSA-65","kid":"pq","pub":"AAAA"},{"kty":"EC","crv":"P-999","kid":"ec","x":"AA","y":"AA"},`, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, document)
	}))
	t.Cleanup(server.Close)
	v := env.newVerifier(t, ProviderConfig{JWKSURI: server.URL})

	if _, err := v.Verify(context.Background(), env.signToken(t, nil)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := v.Verify(context.Background(), env.signTokenWithKid(t, "pq", nil)); err == nil {
		t.Fatal("a token naming the unknown key was accepted")
	}
}

func TestVerifyWithNonceRefusesAnEmptyExpectedNonce(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	for name, mutate := range map[string]func(jwt.Token){
		"token without nonce": nil,
		"token with nonce":    func(tok jwt.Token) { _ = tok.Set("nonce", "n") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := v.VerifyWithNonce(context.Background(), env.signToken(t, mutate), ""); !errors.Is(err, ErrMissingNonce) {
				t.Fatalf("error = %v, want ErrMissingNonce", err)
			}
		})
	}
}

func TestVerifyDoesNotRepeatTheExpectedNonce(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	token := env.signToken(t, func(tok jwt.Token) { _ = tok.Set("nonce", "other") })
	_, err := v.VerifyWithNonce(context.Background(), token, "session-nonce")
	if !errors.Is(err, ErrInvalidNonce) || strings.Contains(err.Error(), "session-nonce") {
		t.Fatalf("error = %v, want ErrInvalidNonce without the expected value", err)
	}
}

// OIDC Core section 2: exp and iat are required.
func TestVerifyRequiresTheTimeClaims(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	for _, claim := range []string{jwt.ExpirationKey, jwt.IssuedAtKey} {
		t.Run(claim, func(t *testing.T) {
			t.Parallel()
			token := env.signToken(t, func(tok jwt.Token) { _ = tok.Remove(claim) })
			if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrMalformedToken) {
				t.Fatalf("error = %v, want ErrMalformedToken", err)
			}
		})
	}
}
