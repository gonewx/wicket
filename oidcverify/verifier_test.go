// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket/test/common"
)

const (
	testIssuer   = "https://issuer.example.com"
	testAudience = "test-audience"
	testSubject  = "user-123"
	testEmail    = "user@example.com"
)

type testEnv struct {
	privKey  *rsa.PrivateKey
	kid      string
	jwksSrv  *httptest.Server
	clock    *common.MockSystemClock
	fixedNow time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	pub := &priv.PublicKey
	key, err := jwk.Import(pub)
	if err != nil {
		t.Fatalf("import public key: %v", err)
	}
	if err := jwk.AssignKeyID(key); err != nil {
		t.Fatalf("assign key ID: %v", err)
	}
	kid, _ := key.KeyID()

	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		t.Fatalf("add key to set: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		buf, err := json.Marshal(set)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(buf)
	}))
	t.Cleanup(srv.Close)

	fixedNow := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	clock := common.NewMockSystemClock()
	clock.SetNow(fixedNow)

	return &testEnv{
		privKey:  priv,
		kid:      kid,
		jwksSrv:  srv,
		clock:    clock,
		fixedNow: fixedNow,
	}
}

func (e *testEnv) newVerifier(t *testing.T, cfg ProviderConfig) Verifier {
	t.Helper()
	if cfg.Issuer == "" {
		cfg.Issuer = testIssuer
	}
	if cfg.JWKSURI == "" {
		cfg.JWKSURI = e.jwksSrv.URL
	}
	if cfg.Audience == "" {
		cfg.Audience = testAudience
	}
	v, err := NewVerifier(context.Background(), cfg, e.clock)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func (e *testEnv) signToken(t *testing.T, mutate func(jwt.Token)) string {
	t.Helper()
	return e.signTokenWithKid(t, e.kid, mutate)
}

func (e *testEnv) signTokenWithKid(t *testing.T, kid string, mutate func(jwt.Token)) string {
	t.Helper()

	tok := jwt.New()
	tok.Set(jwt.SubjectKey, testSubject)
	tok.Set(jwt.IssuerKey, testIssuer)
	tok.Set(jwt.AudienceKey, []string{testAudience})
	tok.Set(jwt.ExpirationKey, e.fixedNow.Add(time.Hour))
	tok.Set(jwt.IssuedAtKey, e.fixedNow.Add(-time.Minute))
	tok.Set("email", testEmail)
	tok.Set("email_verified", true)

	if mutate != nil {
		mutate(tok)
	}

	key, err := jwk.Import(e.privKey)
	if err != nil {
		t.Fatalf("import private key: %v", err)
	}
	key.Set(jwk.KeyIDKey, kid)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return string(signed)
}

func TestVerify(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	validToken := env.signToken(t, nil)

	tests := map[string]struct {
		token   string
		wantErr error
		wantSub string
	}{
		"valid token": {
			token:   validToken,
			wantSub: testSubject,
		},
		"expired token": {
			token: env.signToken(t, func(tok jwt.Token) {
				tok.Set(jwt.ExpirationKey, env.fixedNow.Add(-time.Hour))
			}),
			wantErr: ErrTokenExpired,
		},
		"wrong audience": {
			token: env.signToken(t, func(tok jwt.Token) {
				tok.Set(jwt.AudienceKey, []string{"wrong-audience"})
			}),
			wantErr: ErrInvalidAudience,
		},
		"wrong issuer": {
			token: env.signToken(t, func(tok jwt.Token) {
				tok.Set(jwt.IssuerKey, "https://evil.example.com")
			}),
			wantErr: ErrInvalidIssuer,
		},
		"tampered signature": {
			token: func() string {
				tok := env.signToken(t, nil)
				raw := []byte(tok)
				lastDot := len(raw) - 5
				if raw[lastDot] == 'A' {
					raw[lastDot] = 'B'
				} else {
					raw[lastDot] = 'A'
				}
				return string(raw)
			}(),
			wantErr: ErrInvalidSignature,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result, err := v.Verify(context.Background(), tc.token)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error %v, got nil", tc.wantErr)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error wrapping %v, got: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Subject != tc.wantSub {
				t.Errorf("Subject = %q, want %q", result.Subject, tc.wantSub)
			}
		})
	}
}

func TestVerifyValidTokenFields(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	token := env.signToken(t, nil)
	result, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.Subject != testSubject {
		t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
	}
	if result.Email != testEmail {
		t.Errorf("Email = %q, want %q", result.Email, testEmail)
	}
	if !result.EmailVerified {
		t.Error("EmailVerified = false, want true")
	}
	if result.Issuer != testIssuer {
		t.Errorf("Issuer = %q, want %q", result.Issuer, testIssuer)
	}
	if len(result.Audience) != 1 || result.Audience[0] != testAudience {
		t.Errorf("Audience = %v, want [%q]", result.Audience, testAudience)
	}
}

func TestVerifyWrongKid(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	token := env.signTokenWithKid(t, "nonexistent-kid", nil)

	_, err := v.Verify(context.Background(), token)
	if err == nil {
		t.Fatal("expected error for wrong kid, got nil")
	}
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got: %v", err)
	}
}

func TestVerifyAlgNone(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-123","iss":"https://issuer.example.com","aud":["test-audience"],"exp":9999999999}`))
	unsignedToken := header + "." + payload + "."

	_, err := v.Verify(context.Background(), unsignedToken)
	if err == nil {
		t.Fatal("expected error for alg=none, got nil")
	}
	if !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm, got: %v", err)
	}
}

func TestVerifyHS256Downgrade(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	tok := jwt.New()
	tok.Set(jwt.SubjectKey, testSubject)
	tok.Set(jwt.IssuerKey, testIssuer)
	tok.Set(jwt.AudienceKey, []string{testAudience})
	tok.Set(jwt.ExpirationKey, env.fixedNow.Add(time.Hour))
	tok.Set(jwt.IssuedAtKey, env.fixedNow)

	key, err := jwk.Import([]byte("super-secret-hmac-key-that-is-long-enough"))
	if err != nil {
		t.Fatalf("import HMAC key: %v", err)
	}
	key.Set(jwk.KeyIDKey, env.kid)

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), key))
	if err != nil {
		t.Fatalf("sign with HS256: %v", err)
	}

	_, err = v.Verify(context.Background(), string(signed))
	if err == nil {
		t.Fatal("expected error for HS256 downgrade, got nil")
	}
	if !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm, got: %v", err)
	}
}

func TestVerifyNonceRequired(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{NonceRequired: true})

	tokenNoNonce := env.signToken(t, nil)
	_, err := v.Verify(context.Background(), tokenNoNonce)
	if err == nil {
		t.Fatal("expected error for missing nonce, got nil")
	}
	if !errors.Is(err, ErrMissingNonce) {
		t.Fatalf("expected ErrMissingNonce, got: %v", err)
	}
}

func TestVerifyWithNonce(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	tokenWithNonce := env.signToken(t, func(tok jwt.Token) {
		tok.Set("nonce", "expected-nonce-123")
	})

	result, err := v.VerifyWithNonce(context.Background(), tokenWithNonce, "expected-nonce-123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Subject != testSubject {
		t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
	}

	_, err = v.VerifyWithNonce(context.Background(), tokenWithNonce, "wrong-nonce")
	if err == nil {
		t.Fatal("expected error for wrong nonce, got nil")
	}
	if !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce, got: %v", err)
	}
}

func TestVerifyClockInjection(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{ClockSkew: 0})

	token := env.signToken(t, func(tok jwt.Token) {
		tok.Set(jwt.ExpirationKey, env.fixedNow.Add(30*time.Second))
		tok.Set(jwt.IssuedAtKey, env.fixedNow.Add(-time.Minute))
	})

	result, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("token should be valid at fixed time: %v", err)
	}
	if result.Subject != testSubject {
		t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
	}

	env.clock.SetNow(env.fixedNow.Add(time.Hour))
	_, err = v.Verify(context.Background(), token)
	if err == nil {
		t.Fatal("token should be expired after clock advance")
	}
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired after clock advance, got: %v", err)
	}
}

func TestVerifyKidRefreshFallback(t *testing.T) {
	t.Parallel()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	pub := &priv.PublicKey
	key, err := jwk.Import(pub)
	if err != nil {
		t.Fatalf("import public key: %v", err)
	}
	jwk.AssignKeyID(key)
	kid, _ := key.KeyID()

	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other RSA key: %v", err)
	}
	otherPub := &otherPriv.PublicKey
	otherKey, err := jwk.Import(otherPub)
	if err != nil {
		t.Fatalf("import other public key: %v", err)
	}
	jwk.AssignKeyID(otherKey)

	initialSet := jwk.NewSet()
	initialSet.AddKey(otherKey)

	updatedSet := jwk.NewSet()
	updatedSet.AddKey(key)

	var mu sync.Mutex
	currentSet := initialSet
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		s := currentSet
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(s)
		_, _ = w.Write(buf)
	}))
	t.Cleanup(srv.Close)

	fixedNow := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	clock := common.NewMockSystemClock()
	clock.SetNow(fixedNow)

	v, err := NewVerifier(context.Background(), ProviderConfig{
		Issuer:   testIssuer,
		JWKSURI:  srv.URL,
		Audience: testAudience,
	}, clock)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	tok := jwt.New()
	tok.Set(jwt.SubjectKey, testSubject)
	tok.Set(jwt.IssuerKey, testIssuer)
	tok.Set(jwt.AudienceKey, []string{testAudience})
	tok.Set(jwt.ExpirationKey, fixedNow.Add(time.Hour))
	tok.Set(jwt.IssuedAtKey, fixedNow)

	privJwk, _ := jwk.Import(priv)
	privJwk.Set(jwk.KeyIDKey, kid)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJwk))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	mu.Lock()
	currentSet = updatedSet
	mu.Unlock()

	result, err := v.Verify(context.Background(), string(signed))
	if err != nil {
		t.Fatalf("expected success after kid refresh fallback, got: %v", err)
	}
	if result.Subject != testSubject {
		t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
	}
}

func TestVerifyGoogleDualIssuer(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{
		Issuers:   []string{GoogleIssuerHTTPS, GoogleIssuerPlain},
		Audiences: []string{testAudience},
	})

	tests := map[string]struct {
		issuer  string
		wantErr error
	}{
		"https issuer accepted": {
			issuer: GoogleIssuerHTTPS,
		},
		"plain issuer accepted": {
			issuer: GoogleIssuerPlain,
		},
		"unknown issuer rejected": {
			issuer:  "https://evil.example.com",
			wantErr: ErrInvalidIssuer,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			token := env.signToken(t, func(tok jwt.Token) {
				tok.Set(jwt.IssuerKey, tc.issuer)
			})

			result, err := v.Verify(context.Background(), token)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error %v, got nil", tc.wantErr)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error wrapping %v, got: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Subject != testSubject {
				t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
			}
		})
	}
}

func TestVerifyMultiAudience(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{
		Issuers:   []string{testIssuer},
		Audiences: []string{"client-a", "client-b"},

		TrustedAudiences: []string{"service"},
	})

	tests := map[string]struct {
		aud     []string
		wantErr error
	}{
		"matching first audience": {
			aud: []string{"client-a"},
		},
		"matching second audience": {
			aud: []string{"client-b"},
		},
		"all accepted": {
			aud: []string{"client-a", "client-b"},
		},
		"accepted twice": {
			aud: []string{"client-a", "client-a"},
		},
		"accepted and trusted": {
			aud: []string{"service", "client-b"},
		},
		"trusted only": {
			aud:     []string{"service"},
			wantErr: ErrInvalidAudience,
		},
		"accepted and unknown": {
			aud:     []string{"client-c", "client-b"},
			wantErr: ErrInvalidAudience,
		},
		"accepted, trusted and unknown": {
			aud:     []string{"client-a", "service", "client-c"},
			wantErr: ErrInvalidAudience,
		},
		"accepted and empty": {
			aud:     []string{"client-a", ""},
			wantErr: ErrInvalidAudience,
		},
		"none": {
			aud:     []string{},
			wantErr: ErrInvalidAudience,
		},
		"no intersection rejected": {
			aud:     []string{"client-c"},
			wantErr: ErrInvalidAudience,
		},
		"multiple non-matching rejected": {
			aud:     []string{"client-x", "client-y"},
			wantErr: ErrInvalidAudience,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			token := env.signToken(t, func(tok jwt.Token) {
				tok.Set(jwt.AudienceKey, tc.aud)
			})

			result, err := v.Verify(context.Background(), token)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error %v, got nil", tc.wantErr)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error wrapping %v, got: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Subject != testSubject {
				t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
			}
		})
	}
}

func TestVerifyAppleEmailMissing(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	token := env.signToken(t, func(tok jwt.Token) {
		tok.Set("email", nil)
		tok.Set("email_verified", nil)
	})

	result, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Email != "" {
		t.Errorf("Email = %q, want empty string", result.Email)
	}
	if result.EmailVerified {
		t.Error("EmailVerified = true, want false when email missing")
	}
}

func TestVerifyAppleEmailPrivateRelay(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	const relayEmail = "xyz123@privaterelay.appleid.com"
	token := env.signToken(t, func(tok jwt.Token) {
		tok.Set("email", relayEmail)
		tok.Set("email_verified", true)
	})

	result, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Email != relayEmail {
		t.Errorf("Email = %q, want %q", result.Email, relayEmail)
	}
	if !result.EmailVerified {
		t.Error("EmailVerified = false, want true")
	}
}

func TestAppleConfigPreset(t *testing.T) {
	t.Parallel()

	cfg := AppleConfig("com.example.app")

	if len(cfg.Issuers) != 1 || cfg.Issuers[0] != AppleIssuer {
		t.Errorf("Issuers = %v, want [%q]", cfg.Issuers, AppleIssuer)
	}
	if cfg.JWKSURI != AppleJWKSURI {
		t.Errorf("JWKSURI = %q, want %q", cfg.JWKSURI, AppleJWKSURI)
	}
	if len(cfg.Audiences) != 1 || cfg.Audiences[0] != "com.example.app" {
		t.Errorf("Audiences = %v, want [com.example.app]", cfg.Audiences)
	}
	if cfg.ClockSkew != 5*time.Minute {
		t.Errorf("ClockSkew = %v, want 5m", cfg.ClockSkew)
	}
	if cfg.NonceRequired {
		t.Error("NonceRequired = true, want false")
	}
}

func TestGoogleConfigPreset(t *testing.T) {
	t.Parallel()

	cfg := GoogleConfig("web-client-id", "ios-client-id")

	if len(cfg.Issuers) != 2 {
		t.Fatalf("Issuers len = %d, want 2", len(cfg.Issuers))
	}
	if cfg.Issuers[0] != GoogleIssuerHTTPS || cfg.Issuers[1] != GoogleIssuerPlain {
		t.Errorf("Issuers = %v, want [%q, %q]", cfg.Issuers, GoogleIssuerHTTPS, GoogleIssuerPlain)
	}
	if cfg.JWKSURI != GoogleJWKSURI {
		t.Errorf("JWKSURI = %q, want %q", cfg.JWKSURI, GoogleJWKSURI)
	}
	if len(cfg.Audiences) != 2 || cfg.Audiences[0] != "web-client-id" || cfg.Audiences[1] != "ios-client-id" {
		t.Errorf("Audiences = %v, want [web-client-id, ios-client-id]", cfg.Audiences)
	}
	if cfg.ClockSkew != 5*time.Minute {
		t.Errorf("ClockSkew = %v, want 5m", cfg.ClockSkew)
	}
	if cfg.NonceRequired {
		t.Error("NonceRequired = true, want false")
	}
}

func TestNewVerifierRejectsDegenerateConfig(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	// withLocalJWKS points the preset at the test server so the success rows
	// never touch the real IdP endpoints.
	withLocalJWKS := func(cfg ProviderConfig) ProviderConfig {
		cfg.JWKSURI = env.jwksSrv.URL
		return cfg
	}

	with := func(change func(*ProviderConfig)) ProviderConfig {
		cfg := withLocalJWKS(AppleConfig("com.example.app"))
		change(&cfg)
		return cfg
	}
	withURI := func(uri string) ProviderConfig {
		return with(func(c *ProviderConfig) { c.JWKSURI = uri })
	}

	tests := []struct {
		name    string
		cfg     ProviderConfig
		wantErr string // empty means construction must succeed
	}{
		{name: "apple empty audience", cfg: AppleConfig(""), wantErr: "audience entries must not be empty"},
		{name: "google no audiences", cfg: GoogleConfig(), wantErr: "at least one audience"},
		{name: "google empty audience entry", cfg: GoogleConfig("a", ""), wantErr: "audience entries must not be empty (index 1)"},
		{name: "apple whitespace audience", cfg: AppleConfig("  "), wantErr: "audience entries must not be empty"},
		{
			name: "whitespace issuer entry",
			cfg: ProviderConfig{
				Issuers:   []string{AppleIssuer, " "},
				JWKSURI:   AppleJWKSURI,
				Audiences: []string{"com.example.app"},
			},
			wantErr: "issuer entries must not be empty (index 1)",
		},
		{
			name:    "whitespace singular issuer",
			cfg:     ProviderConfig{Issuer: " ", JWKSURI: AppleJWKSURI, Audience: "x"},
			wantErr: "issuer entries must not be empty",
		},
		{
			name:    "whitespace singular audience",
			cfg:     ProviderConfig{Issuer: AppleIssuer, JWKSURI: AppleJWKSURI, Audience: "\t"},
			wantErr: "audience entries must not be empty",
		},
		{
			name:    "padded singular audience",
			cfg:     ProviderConfig{Issuer: AppleIssuer, JWKSURI: AppleJWKSURI, Audience: " web "},
			wantErr: "audience entries must not have leading or trailing whitespace (index 0)",
		},
		{
			name:    "trailing newline audience entry",
			cfg:     ProviderConfig{Issuer: AppleIssuer, JWKSURI: AppleJWKSURI, Audiences: []string{"a", "b\n"}},
			wantErr: "audience entries must not have leading or trailing whitespace (index 1)",
		},
		{
			name:    "padded singular issuer",
			cfg:     ProviderConfig{Issuer: " x", JWKSURI: AppleJWKSURI, Audience: "web"},
			wantErr: "issuer entries must not have leading or trailing whitespace (index 0)",
		},
		{
			name:    "padded issuer entry",
			cfg:     ProviderConfig{Issuers: []string{"x", "y "}, JWKSURI: AppleJWKSURI, Audience: "web"},
			wantErr: "issuer entries must not have leading or trailing whitespace (index 1)",
		},
		{name: "apple padded audience", cfg: AppleConfig("web\n"), wantErr: "leading or trailing whitespace (index 0)"},
		{name: "blank trusted audience", cfg: with(func(c *ProviderConfig) { c.TrustedAudiences = []string{"a", ""} }), wantErr: "trusted audience entries must not be empty"},
		{name: "padded trusted audience", cfg: with(func(c *ProviderConfig) { c.TrustedAudiences = []string{" a"} }), wantErr: "leading or trailing whitespace (index 0)"},
		{name: "no JWKS URI", cfg: withURI(""), wantErr: "must be an absolute URL"},
		{name: "relative JWKS URI", cfg: withURI("/jwks"), wantErr: "must be an absolute URL"},
		{name: "JWKS URI without a scheme", cfg: withURI("//idp.example.com/jwks"), wantErr: "must be an absolute URL"},
		{name: "JWKS URI without a host", cfg: withURI("https:///jwks"), wantErr: "no host"},
		{name: "JWKS URI with one slash", cfg: withURI("https:/idp.example.com/jwks"), wantErr: "no host"},
		{name: "JWKS URI with only user information", cfg: withURI("https://user:hunter2@/jwks"), wantErr: "no host"},
		{name: "unparseable JWKS URI", cfg: withURI("https://user:hunter2@idp example.com"), wantErr: "not a valid URL"},
		{name: "negative clock skew", cfg: with(func(c *ProviderConfig) { c.ClockSkew = -time.Second }), wantErr: "ClockSkew must not be negative"},
		{name: "apple valid", cfg: withLocalJWKS(AppleConfig("com.example.app"))},
		{name: "google valid", cfg: withLocalJWKS(GoogleConfig("web", "ios"))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(t.Context(), tt.cfg, env.clock)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("NewVerifier: unexpected error: %v", err)
				}
				if v == nil {
					t.Fatal("NewVerifier returned nil verifier without error")
				}
				return
			}
			if err == nil {
				t.Fatalf("NewVerifier: expected error containing %q, got nil", tt.wantErr)
			}
			if v != nil {
				t.Errorf("NewVerifier returned non-nil verifier alongside error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
			if !strings.HasPrefix(err.Error(), "oidcverify:") {
				t.Errorf("error = %q, want oidcverify: prefix", err.Error())
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error = %q repeats the JWKS URI", err.Error())
			}
		})
	}
}

func TestVerifyFirstCallFetchesDeferredJWKS(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		// The response to the fetch deferred by registration is held, so it
		// cannot have completed by the time Verify runs. Verify must fetch the
		// key set itself rather than report the resource as not ready.
		jwks := newCountingJWKSWithFirstDelay(t, publicSetFor(t, env.privKey, env.kid), 300*time.Millisecond)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		jwks.waitForRegistrationFetch(t)

		result, err := v.Verify(context.Background(), env.signToken(t, nil))
		if err != nil {
			t.Fatalf("first Verify after construction: %v", err)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
	})
}

// countingJWKS is a JWKS endpoint that counts requests and whose published key
// set can be swapped, so tests can observe how often the verifier fetches.
type countingJWKS struct {
	srv   *httptest.Server
	mu    sync.Mutex
	set   jwk.Set
	count int
	fail  bool
	ready time.Time
}

func newCountingJWKS(t *testing.T, set jwk.Set) *countingJWKS {
	t.Helper()
	return newCountingJWKSWithFirstDelay(t, set, 0)
}

// newCountingJWKSWithFirstDelay holds every response until delay after the
// first request, so the fetch deferred by registration cannot complete before
// the first Verify.
func newCountingJWKSWithFirstDelay(t *testing.T, set jwk.Set, delay time.Duration) *countingJWKS {
	t.Helper()
	c := &countingJWKS{set: set}
	c.srv = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		if c.count == 0 {
			c.ready = time.Now().Add(delay)
		}
		c.count++
		ready := c.ready
		c.mu.Unlock()
		time.Sleep(time.Until(ready))
		c.mu.Lock()
		s, fail := c.set, c.fail
		c.mu.Unlock()
		if fail {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(s)
		_, _ = w.Write(buf)
	}))
	return c
}

func (c *countingJWKS) requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func (c *countingJWKS) setFailing(fail bool) {
	c.mu.Lock()
	c.fail = fail
	c.mu.Unlock()
}

func (c *countingJWKS) publish(set jwk.Set) {
	c.mu.Lock()
	c.set = set
	c.mu.Unlock()
}

// settle returns the request count once every fetch under way is done, the one
// registration defers to the background included.
func (c *countingJWKS) settle(t *testing.T) int {
	t.Helper()
	return settled(c.requests)
}

// waitForRegistrationFetch waits until the fetch registration defers to the
// background has reached the endpoint.
func (c *countingJWKS) waitForRegistrationFetch(t *testing.T) {
	t.Helper()
	// The cache starts it with a timer of one nanosecond.
	synctest.Sleep(time.Millisecond)
	if got := c.requests(); got != 1 {
		t.Fatalf("JWKS requests before the first Verify = %d, want 1", got)
	}
}

// settled gives everything under way in the bubble a second to finish and
// returns the request count. The clock of a bubble moves only when all its
// goroutines wait for it, so the second is not one of the machine and no fetch
// can be late.
func settled(requests func() int) int {
	synctest.Sleep(time.Second)
	return requests()
}

// inBubble runs test in a synctest bubble, where time is simulated and the
// JWKS endpoints of httptest.NewTestServer are reached without the network. The
// keys of env are generated outside.
func inBubble(t *testing.T, test func(t *testing.T, env *testEnv)) {
	t.Helper()
	t.Parallel()
	env := newTestEnv(t)
	synctest.Test(t, func(t *testing.T) { test(t, env) })
}

// newVerifierTo builds a verifier that fetches its JWKS from path on srv, with
// JWKS HTTP requests that time out after httpTimeout, or as those of NewVerifier
// do when it is zero. It is closed when the
// test ends, which a bubble requires.
func (e *testEnv) newVerifierTo(t *testing.T, srv *httptest.Server, path string, httpTimeout time.Duration) Verifier {
	t.Helper()
	client := &http.Client{Transport: srv.Client().Transport, Timeout: httpTimeout}
	cfg := ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: srv.URL + path}
	v, err := newVerifier(context.Background(), cfg, e.clock, client)
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	t.Cleanup(func() {
		if err := v.(io.Closer).Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return v
}

func publicSetFor(t *testing.T, priv *rsa.PrivateKey, kid string) jwk.Set {
	t.Helper()
	key, err := jwk.Import(&priv.PublicKey)
	if err != nil {
		t.Fatalf("import public key: %v", err)
	}
	key.Set(jwk.KeyIDKey, kid)
	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		t.Fatalf("add key: %v", err)
	}
	return set
}

// newWarmCountingVerifier returns a verifier backed by a counting JWKS server
// publishing env's key, warmed with one valid token, plus the settled count.
func newWarmCountingVerifier(t *testing.T, env *testEnv) (Verifier, *countingJWKS, int) {
	t.Helper()
	jwks := newCountingJWKS(t, publicSetFor(t, env.privKey, env.kid))
	v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
	if _, err := v.Verify(context.Background(), env.signToken(t, nil)); err != nil {
		t.Fatalf("warm-up Verify: %v", err)
	}
	return v, jwks, jwks.settle(t)
}

func expectKeyNotFound(t *testing.T, v Verifier, token string) {
	t.Helper()
	_, err := v.Verify(context.Background(), token)
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got: %v", err)
	}
}

func TestVerifyRandomKidFloodFetchesOnce(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		for i := 0; i < 20; i++ {
			expectKeyNotFound(t, v, env.signTokenWithKid(t, fmt.Sprintf("random-kid-%d", i), nil))
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches during serial flood = %d, want 1", got)
		}

		// Past the cooldown a new unknown kid may fetch exactly once more.
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "after-cooldown-kid", nil))
		if got := jwks.requests() - base; got != 2 {
			t.Fatalf("JWKS fetches after cooldown = %d, want 2", got)
		}
	})
}

func TestVerifyConcurrentRandomKidFloodFetchesOnce(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		const n = 32
		tokens := make([]string, n)
		for i := range tokens {
			tokens[i] = env.signTokenWithKid(t, fmt.Sprintf("concurrent-kid-%d", i), nil)
		}

		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{})
		for i := range tokens {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				_, errs[i] = v.Verify(context.Background(), tokens[i])
			}(i)
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if !errors.Is(err, ErrKeyNotFound) {
				t.Errorf("token %d: expected ErrKeyNotFound, got: %v", i, err)
			}
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches during concurrent flood = %d, want 1", got)
		}
	})
}

func TestVerifyMissingKidNegativeCache(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		token := env.signTokenWithKid(t, "confirmed-missing-kid", nil)
		expectKeyNotFound(t, v, token)
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches after first miss = %d, want 1", got)
		}

		// Cooldown over, negative-cache TTL not: the same kid must not fetch.
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		expectKeyNotFound(t, v, token)
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches for negatively cached kid = %d, want 1", got)
		}

		// Once the TTL lapses the kid is re-checked against the IdP.
		env.clock.SetNow(env.fixedNow.Add(missingKidTTL + time.Second))
		expectKeyNotFound(t, v, token)
		if got := jwks.requests() - base; got != 2 {
			t.Fatalf("JWKS fetches after negative-cache TTL = %d, want 2", got)
		}

		// A kid in the cached set is never blocked by cooldown or negative cache.
		if _, err := v.Verify(context.Background(), env.signToken(t, nil)); err != nil {
			t.Fatalf("Verify with cached kid during cooldown: %v", err)
		}
	})
}

func TestVerifyKeyRotationAfterCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, _ := newWarmCountingVerifier(t, env)

		// Occupy the cooldown with an unrelated miss.
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unrelated-kid", nil))
		base := jwks.requests()

		// The IdP rotates to a new key during the cooldown.
		rotatedPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate RSA key: %v", err)
		}
		rotated := &testEnv{privKey: rotatedPriv, kid: "rotated-kid", clock: env.clock, fixedNow: env.fixedNow}
		jwks.publish(publicSetFor(t, rotatedPriv, rotated.kid))
		rotatedToken := rotated.signToken(t, nil)

		expectKeyNotFound(t, v, rotatedToken)
		if got := jwks.requests() - base; got != 0 {
			t.Fatalf("JWKS fetches for rejection during cooldown = %d, want 0", got)
		}

		// After the cooldown the rejected kid was not negatively cached, so it
		// triggers a fetch and verifies.
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		result, err := v.Verify(context.Background(), rotatedToken)
		if err != nil {
			t.Fatalf("Verify rotated kid after cooldown: %v", err)
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches for rotated kid after cooldown = %d, want 1", got)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
	})
}

func TestVerifyKeyRotationWithoutCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		rotatedPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate RSA key: %v", err)
		}
		rotated := &testEnv{privKey: rotatedPriv, kid: "rotated-kid", clock: env.clock, fixedNow: env.fixedNow}
		jwks.publish(publicSetFor(t, rotatedPriv, rotated.kid))

		if _, err := v.Verify(context.Background(), rotated.signToken(t, nil)); err != nil {
			t.Fatalf("Verify rotated kid: %v", err)
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches for rotated kid = %d, want 1", got)
		}
	})
}

func TestVerifyEmailVerifiedForms(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})

	cases := []struct {
		name  string
		value any // nil means the claim is absent
		want  bool
	}{
		{"number 1", 1, true},
		{"number 0", 0, false},
		{"number 2", 2, false},
		{"float 1", 1.0, true},
		{"bool true", true, true},
		{"bool false", false, false},
		{"string true", "true", true},
		{"string false", "false", false},
		{"missing", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := env.signToken(t, func(tok jwt.Token) {
				if tc.value == nil {
					tok.Remove("email_verified")
					return
				}
				tok.Set("email_verified", tc.value)
			})
			result, err := v.Verify(context.Background(), token)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if result.EmailVerified != tc.want {
				t.Errorf("EmailVerified = %v, want %v", result.EmailVerified, tc.want)
			}
		})
	}
}

func TestForcedRefreshIgnoresCancelledContext(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := v.(*verifier).refreshForMissingKid(ctx, "unknown-kid", false)
		if !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("expected ErrKeyNotFound, got: %v", err)
		}
		// The caller returns at once; the fetch goes on without it.
		if got := jwks.settle(t) - base; got != 1 {
			t.Fatalf("JWKS fetches for claimed slot with cancelled ctx = %d, want 1", got)
		}
	})
}

func TestVerifyForcedRefreshFailureKeepsCooldown(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newWarmCountingVerifier(t, env)

		jwks.setFailing(true)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid-a", nil))
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid-b", nil))
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches with failing IdP = %d, want 1", got)
		}
	})
}

func TestVerifyColdStartUnknownKidCountsAsRefresh(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newCountingJWKSWithFirstDelay(t, publicSetFor(t, env.privKey, env.kid), 300*time.Millisecond)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		jwks.waitForRegistrationFetch(t)

		// The first Verify finds no cached set and fetches it synchronously; that
		// fetch counts as the forced refresh for the unknown kid.
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "cold-unknown-kid-a", nil))
		base := jwks.settle(t)
		// At most the fetch deferred by registration plus the synchronous initial
		// fetch; a third request would be a second, forced refresh.
		if base > 2 {
			t.Fatalf("JWKS fetches for cold-start miss = %d, want at most 2", base)
		}

		expectKeyNotFound(t, v, env.signTokenWithKid(t, "cold-unknown-kid-b", nil))
		if got := jwks.requests() - base; got != 0 {
			t.Fatalf("JWKS fetches after cold-start miss = %d, want 0", got)
		}

		// The cold-start miss was confirmed by a real fetch, so it is negatively
		// cached: after the cooldown but within the TTL it still must not fetch.
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "cold-unknown-kid-a", nil))
		if got := jwks.requests() - base; got != 0 {
			t.Fatalf("JWKS fetches for negatively cached cold-start kid = %d, want 0", got)
		}
	})
}

func TestVerifyColdStartSuccessDoesNotDelayForcedRefresh(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		// Holding the fetch deferred by registration forces the first Verify
		// through the cold-start path.
		jwks := newCountingJWKSWithFirstDelay(t, publicSetFor(t, env.privKey, env.kid), 300*time.Millisecond)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		jwks.waitForRegistrationFetch(t)
		if _, err := v.Verify(context.Background(), env.signToken(t, nil)); err != nil {
			t.Fatalf("cold-start Verify: %v", err)
		}
		base := jwks.settle(t)

		// The successful cold-start fetch claimed no forced-refresh cooldown, so
		// the first unknown kid afterwards forces exactly one fetch.
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "post-cold-start-kid", nil))
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches for first unknown kid after cold start = %d, want 1", got)
		}
	})
}

func TestMissingKidCachePrunesExpiredAndRespectsCapacity(t *testing.T) {
	t.Parallel()

	if missingKidTTL <= forcedRefreshCooldown {
		t.Fatalf("missingKidTTL (%v) must exceed forcedRefreshCooldown (%v)", missingKidTTL, forcedRefreshCooldown)
	}

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := &verifier{missingKids: make(map[string]time.Time)}

	// A full cache of expired entries is pruned, so a new miss is recorded.
	expired := now.Add(-missingKidTTL - time.Second)
	for i := 0; i < missingKidCapacity; i++ {
		v.missingKids[fmt.Sprintf("expired-%d", i)] = expired
	}
	v.recordMissingKidLocked("fresh-kid", now)
	if _, ok := v.missingKids["fresh-kid"]; !ok {
		t.Fatal("fresh kid not recorded after pruning expired entries")
	}
	if len(v.missingKids) != 1 {
		t.Fatalf("negative cache size after pruning = %d, want 1", len(v.missingKids))
	}

	// A full cache of live entries skips the insert.
	for i := 0; len(v.missingKids) < missingKidCapacity; i++ {
		v.missingKids[fmt.Sprintf("live-%d", i)] = now
	}
	v.recordMissingKidLocked("overflow-kid", now)
	if _, ok := v.missingKids["overflow-kid"]; ok {
		t.Fatal("kid recorded although the negative cache was full")
	}
	if len(v.missingKids) != missingKidCapacity {
		t.Fatalf("negative cache size = %d, want %d", len(v.missingKids), missingKidCapacity)
	}
}

// newColdFailingVerifier returns a verifier whose JWKS endpoint has failed
// every request so far, so its cache has never been populated, plus the
// endpoint and the settled request count.
func newColdFailingVerifier(t *testing.T, env *testEnv) (Verifier, *countingJWKS, int) {
	t.Helper()
	jwks := newCountingJWKS(t, publicSetFor(t, env.privKey, env.kid))
	jwks.setFailing(true)
	v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
	return v, jwks, settleAfterRegistration(t, jwks.requests)
}

// settleAfterRegistration waits until the fetch that registration defers to
// the background is done and returns the request count, which includes it.
func settleAfterRegistration(t *testing.T, requests func() int) int {
	t.Helper()
	got := settled(requests)
	if got < 1 {
		t.Fatal("registration made no JWKS request")
	}
	return got
}

func TestVerifyColdStartFailureIsRateLimited(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, _ := newColdFailingVerifier(t, env)
		token := env.signToken(t, nil)

		// The first Verify makes one cold-start fetch, which fails.
		before := jwks.requests()
		expectKeyNotFound(t, v, token)
		base := jwks.settle(t)
		if got := base - before; got != 1 {
			t.Fatalf("JWKS fetches for first cold-start Verify = %d, want 1", got)
		}

		// Within the cooldown further Verifies are rejected without fetching.
		for i := 0; i < 10; i++ {
			_, err := v.Verify(context.Background(), token)
			if !errors.Is(err, ErrKeyNotFound) {
				t.Fatalf("Verify %d during cold-start cooldown: expected ErrKeyNotFound, got: %v", i, err)
			}
			if !strings.Contains(err.Error(), "cold-start fetch cooling down") {
				t.Errorf("Verify %d error = %q, want it to mention the cooldown", i, err.Error())
			}
		}
		if got := jwks.settle(t) - base; got != 0 {
			t.Fatalf("JWKS fetches during cold-start cooldown = %d, want 0", got)
		}

		// Past the cooldown, with the IdP recovered, the next Verify fetches and
		// succeeds.
		jwks.setFailing(false)
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		result, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("Verify after cold-start cooldown: %v", err)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches after cold-start cooldown = %d, want 1", got)
		}
	})
}

func TestVerifyConcurrentColdStartSharesFetch(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newCountingJWKSWithFirstDelay(t, publicSetFor(t, env.privKey, env.kid), 300*time.Millisecond)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		jwks.waitForRegistrationFetch(t)
		token := env.signToken(t, nil)

		const n = 32
		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				_, errs[i] = v.Verify(context.Background(), token)
			}(i)
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Errorf("Verify %d during concurrent cold start: %v", i, err)
			}
		}
		// At most the fetch deferred by registration plus one shared cold-start
		// fetch.
		if got := jwks.settle(t); got > 2 {
			t.Fatalf("JWKS fetches during concurrent cold start = %d, want at most 2", got)
		}
	})
}

// gatedJWKS is a JWKS endpoint that fails until open is called, then holds
// each response until release is called, so a cold-start fetch can be kept in
// flight while callers come and go.
type gatedJWKS struct {
	srv     *httptest.Server
	set     jwk.Set
	mu      sync.Mutex
	count   int
	fail    bool
	hold    bool
	gate    chan struct{}
	release func()
}

func newGatedJWKS(t *testing.T, set jwk.Set) *gatedJWKS {
	t.Helper()
	g := &gatedJWKS{set: set, fail: true, gate: make(chan struct{})}
	g.srv = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.count++
		fail, hold := g.fail, g.hold
		g.mu.Unlock()
		if hold {
			<-g.gate
		}
		if fail {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(g.set)
		_, _ = w.Write(buf)
	}))
	var once sync.Once
	g.release = func() { once.Do(func() { close(g.gate) }) }
	t.Cleanup(g.release) // runs before srv.Close
	return g
}

// open makes the endpoint succeed, holding responses until release.
func (g *gatedJWKS) open() {
	g.mu.Lock()
	g.fail, g.hold = false, true
	g.mu.Unlock()
}

func (g *gatedJWKS) requests() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.count
}

func (g *gatedJWKS) settle(t *testing.T) int {
	t.Helper()
	return settled(g.requests)
}

// waitRequests waits until nothing in the bubble can go on, with every fetch
// under way held at the endpoint, and fails unless want requests have arrived.
func (g *gatedJWKS) waitRequests(t *testing.T, want int) {
	t.Helper()
	synctest.Wait()
	if got := g.requests(); got != want {
		t.Fatalf("JWKS requests = %d, want %d", got, want)
	}
}

// startCancellableVerify runs Verify in a goroutine with a context the caller
// ends via the returned cancel, so a test can end it only once the cold-start
// fetch it claims is held at the endpoint.
func startCancellableVerify(v Verifier, token string) (<-chan error, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	go func() {
		_, err := v.Verify(ctx, token)
		res <- err
	}()
	return res, cancel
}

// cancelStarterAndWait cancels a starter whose cold-start fetch is held. It
// checks the starter returned ErrKeyNotFound wrapping context.Canceled at once,
// without waiting for the held fetch or for any timeout.
func cancelStarterAndWait(t *testing.T, res <-chan error, cancel context.CancelFunc) {
	t.Helper()
	cancel()
	synctest.Wait()
	select {
	case err := <-res:
		if !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("Verify with cancelled caller: expected ErrKeyNotFound, got: %v", err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want errors.Is(err, context.Canceled)", err)
		}
	default:
		t.Fatal("Verify did not return when its context ended")
	}
}

func TestVerifyColdStartFetchSurvivesCallerCancel(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newGatedJWKS(t, publicSetFor(t, env.privKey, env.kid))
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		// The failed fetch deferred by registration.
		base := settleAfterRegistration(t, jwks.requests)
		jwks.open()

		// The caller's context ends only once its cold-start fetch is held at the
		// endpoint; it must then return promptly, without waiting for the fetch.
		token := env.signToken(t, nil)
		res, cancel := startCancellableVerify(v, token)
		defer cancel()
		jwks.waitRequests(t, base+1)
		cancelStarterAndWait(t, res, cancel)

		// The fetch outlives the cancelled caller and populates the cache, so the
		// next Verify succeeds without fetching again.
		jwks.release()
		after := jwks.settle(t)
		if got := after - base; got != 1 {
			t.Fatalf("JWKS fetches after releasing the cold-start fetch = %d, want 1", got)
		}
		result, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("Verify after cancelled cold start: %v", err)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
		if got := jwks.requests() - after; got != 0 {
			t.Fatalf("JWKS fetches by Verify after cancelled cold start = %d, want 0", got)
		}
	})
}

func TestVerifyColdStartCancelledStarterDoesNotFailLiveWaiter(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newGatedJWKS(t, publicSetFor(t, env.privKey, env.kid))
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		// The failed fetch deferred by registration.
		base := settleAfterRegistration(t, jwks.requests)
		jwks.open()
		token := env.signToken(t, nil)

		// The starter's context ends while its cold-start fetch is held.
		res, cancel := startCancellableVerify(v, token)
		defer cancel()
		jwks.waitRequests(t, base+1)
		cancelStarterAndWait(t, res, cancel)

		// A live caller joins the fetch while it is still held, then it completes.
		done := make(chan error, 1)
		go func() {
			_, err := v.Verify(context.Background(), token)
			done <- err
		}()
		jwks.waitRequests(t, base+1)
		select {
		case err := <-done:
			t.Fatalf("live waiter returned before the held fetch was released: %v", err)
		default:
		}
		jwks.release()
		synctest.Wait()

		select {
		case err := <-done:
			if err != nil {
				if strings.Contains(err.Error(), "cooling down") {
					t.Fatalf("live waiter failed by the cancelled starter's cooldown: %v", err)
				}
				t.Fatalf("live waiter Verify: %v", err)
			}
		default:
			t.Fatal("live waiter Verify did not return")
		}
		if got := jwks.settle(t) - base; got != 1 {
			t.Fatalf("cold-start JWKS fetches = %d, want 1", got)
		}
	})
}

func TestVerifyColdStartPreCancelledContextDoesNotFetch(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks, base := newColdFailingVerifier(t, env)
		jwks.setFailing(false)
		token := env.signToken(t, nil)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := v.Verify(ctx, token)
		if !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("Verify with pre-cancelled ctx: expected ErrKeyNotFound, got: %v", err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want errors.Is(err, context.Canceled)", err)
		}
		if got := jwks.settle(t) - base; got != 0 {
			t.Fatalf("JWKS fetches for pre-cancelled ctx = %d, want 0", got)
		}

		// The skipped fetch claimed no cooldown: a live caller fetches at once.
		if _, err := v.Verify(context.Background(), token); err != nil {
			t.Fatalf("Verify after pre-cancelled ctx: %v", err)
		}
		if got := jwks.requests() - base; got != 1 {
			t.Fatalf("JWKS fetches after pre-cancelled ctx = %d, want 1", got)
		}
	})
}

// testJWKSHTTPTimeout is the short JWKS HTTP timeout used by the hanging-IdP
// tests in place of jwksHTTPTimeout.
const testJWKSHTTPTimeout = time.Second

// hangingJWKS is a JWKS endpoint that can be switched to accept requests and
// never answer them, like an IdP that accepts the connection but hangs.
type hangingJWKS struct {
	srv   *httptest.Server
	mu    sync.Mutex
	set   jwk.Set
	hang  bool
	count int
	stop  chan struct{}
}

func newHangingJWKS(t *testing.T, set jwk.Set, hang bool) *hangingJWKS {
	t.Helper()
	h := &hangingJWKS{set: set, hang: hang, stop: make(chan struct{})}
	h.srv = httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.count++
		s, hang := h.set, h.hang
		h.mu.Unlock()
		if hang {
			select {
			case <-r.Context().Done():
			case <-h.stop:
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(s)
		_, _ = w.Write(buf)
	}))
	t.Cleanup(func() { close(h.stop) }) // runs before srv.Close
	return h
}

func (h *hangingJWKS) setHanging(hang bool) {
	h.mu.Lock()
	h.hang = hang
	h.mu.Unlock()
}

func (h *hangingJWKS) publish(set jwk.Set) {
	h.mu.Lock()
	h.set = set
	h.mu.Unlock()
}

func (h *hangingJWKS) requests() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

// expectHTTPTimeout checks that a Verify against a hanging IdP returned when
// the HTTP request timed out, with ErrKeyNotFound wrapping the HTTP client's
// timeout error.
func expectHTTPTimeout(t *testing.T, err error, elapsed time.Duration) {
	t.Helper()
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got: %v", err)
	}
	// A *url.Error proves the timeout came from the HTTP client, not from the
	// verifier's own wait (context.DeadlineExceeded is a net.Error as well).
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Fatalf("error = %v, want it to wrap the HTTP client's *url.Error", err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("error = %v, want it to wrap a timed-out net.Error", err)
	}
	if elapsed != testJWKSHTTPTimeout {
		t.Fatalf("Verify against hanging IdP took %v, want the HTTP timeout (%v)", elapsed, testJWKSHTTPTimeout)
	}
}

func TestVerifyColdStartHangingIdPTimesOut(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newHangingJWKS(t, publicSetFor(t, env.privKey, env.kid), true)
		v := env.newVerifierTo(t, jwks.srv, "", testJWKSHTTPTimeout)
		token := env.signToken(t, nil)

		started := time.Now()
		_, err := v.Verify(context.Background(), token)
		expectHTTPTimeout(t, err, time.Since(started))

		// Once the IdP recovers and the cold-start cooldown has passed, the next
		// Verify fetches and succeeds: no worker was left stuck on the hang.
		jwks.setHanging(false)
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		result, err := v.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("Verify after IdP recovered: %v", err)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
	})
}

func TestVerifyForcedRefreshHangingIdPTimesOut(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newHangingJWKS(t, publicSetFor(t, env.privKey, env.kid), false)
		v := env.newVerifierTo(t, jwks.srv, "", testJWKSHTTPTimeout)
		if _, err := v.Verify(context.Background(), env.signToken(t, nil)); err != nil {
			t.Fatalf("warm-up Verify: %v", err)
		}

		jwks.setHanging(true)
		before := jwks.requests()
		started := time.Now()
		_, err := v.Verify(context.Background(), env.signTokenWithKid(t, "unknown-kid", nil))
		expectHTTPTimeout(t, err, time.Since(started))
		if jwks.requests() == before {
			t.Fatal("forced refresh made no JWKS request")
		}

		// The IdP recovers and rotates to a new kid; past the cooldown a token
		// signed with it forces a refresh that succeeds, so the worker is free.
		const rotatedKid = "rotated-kid"
		jwks.publish(publicSetFor(t, env.privKey, rotatedKid))
		jwks.setHanging(false)
		env.clock.SetNow(env.fixedNow.Add(forcedRefreshCooldown + time.Second))
		result, err := v.Verify(context.Background(), env.signTokenWithKid(t, rotatedKid, nil))
		if err != nil {
			t.Fatalf("Verify after IdP recovered: %v", err)
		}
		if result.Subject != testSubject {
			t.Errorf("Subject = %q, want %q", result.Subject, testSubject)
		}
	})
}

func TestJWKSHTTPTimeoutBounds(t *testing.T) {
	t.Parallel()

	// Zero would let jwx fall back to its 30s default; anything above
	// forcedRefreshTimeout would hold a worker past one wait window.
	if jwksHTTPTimeout <= 0 || jwksHTTPTimeout > forcedRefreshTimeout {
		t.Fatalf("jwksHTTPTimeout = %v, want 0 < jwksHTTPTimeout <= forcedRefreshTimeout (%v)", jwksHTTPTimeout, forcedRefreshTimeout)
	}
}

// NewVerifier brings a client without a timeout of its own, for which the
// 30 seconds of jwx must not apply. A Verify would not tell: it gives up after
// forcedRefreshTimeout in any case, while the request goes on.
func TestJWKSRequestEndsAfterTheDefaultTimeout(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		held := make(chan time.Duration, 1)
		stop := make(chan struct{})
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			arrived := time.Now()
			select {
			case <-r.Context().Done():
				held <- time.Since(arrived)
			case <-stop:
			}
		}))
		t.Cleanup(func() { close(stop) })
		env.newVerifierTo(t, srv, "", 0)

		synctest.Sleep(time.Minute)
		select {
		case got := <-held:
			if got != jwksHTTPTimeout {
				t.Errorf("the request of the registration ended after %v, want %v", got, jwksHTTPTimeout)
			}
		default:
			t.Error("the request of the registration did not end")
		}
	})
}

func TestVerifyJWKSRedirectLimitKept(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		// A plain-HTTP chain of 6 redirects ending at a valid JWKS: jwx's
		// redirect policy stops after 5, while Go's default would allow 10.
		set := publicSetFor(t, env.privKey, env.kid)
		const hops = 6
		var mu sync.Mutex
		finalHits, maxHop := 0, -1
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var n int
			if _, err := fmt.Sscanf(r.URL.Path, "/hop/%d", &n); err == nil && n < hops {
				mu.Lock()
				maxHop = max(maxHop, n)
				mu.Unlock()
				http.Redirect(w, r, fmt.Sprintf("/hop/%d", n+1), http.StatusFound)
				return
			}
			if r.URL.Path != fmt.Sprintf("/hop/%d", hops) {
				http.NotFound(w, r)
				return
			}
			mu.Lock()
			finalHits++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			buf, _ := json.Marshal(set)
			_, _ = w.Write(buf)
		}))

		v := env.newVerifierTo(t, srv, "/hop/0", testJWKSHTTPTimeout)
		_, err := v.Verify(context.Background(), env.signToken(t, nil))
		if !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("Verify through %d redirects: expected ErrKeyNotFound, got: %v", hops, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if finalHits != 0 {
			t.Fatalf("final JWKS path received %d requests, want 0", finalHits)
		}
		// The chain was followed up to jwx's cap (it refuses a redirect once 5
		// requests were made, so /hop/4 is the last one reached), proving the
		// failure is the redirect limit and not an earlier error.
		const wantLastHop = 4
		if maxHop != wantLastHop {
			t.Fatalf("last redirect hop reached = %d, want %d", maxHop, wantLastHop)
		}
	})
}
