// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
)

// Each way in which a token itself is at fault has its own error.
func TestVerifyClassifiesTokenErrors(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	header := fmt.Sprintf(`{"alg":"RS256","kid":%q}`, env.kid)
	now := env.fixedNow.Unix()
	claims := func(aud, iat, exp, more string) string {
		return fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":%s,"iat":%s,"exp":%s%s}`, testIssuer, testSubject, aud, iat, exp, more)
	}
	at := func(offset int64) string { return fmt.Sprint(now + offset) }
	own := fmt.Sprintf("%q", testAudience)
	sign := func(payload string) string { return env.signRaw(t, header, payload) }

	valid := claims(own, at(0), at(60), "")
	compact := sign(valid)
	other := env.signToken(t, nil)
	encrypted, err := jwe.Encrypt([]byte(compact), jwe.WithKey(jwa.RSA_OAEP(), &env.privKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	all := []error{ErrMalformedToken, ErrInvalidAlgorithm, ErrKeyNotFound, ErrKeysUnavailable, ErrInvalidSignature,
		ErrTokenExpired, ErrTokenNotYetValid, ErrInvalidIssuer, ErrInvalidAudience, ErrVerifierClosed}
	malformed, notYet := []error{ErrMalformedToken}, []error{ErrTokenNotYetValid, ErrTokenExpired}

	for name, tc := range map[string]struct {
		token string
		want  []error
	}{
		"valid":                      {compact, nil},
		"line break at the end":      {compact + "\n", nil},
		"expired":                    {sign(claims(own, at(-7200), at(-3600), "")), []error{ErrTokenExpired}},
		"nbf in the future":          {sign(claims(own, at(0), at(7200), `,"nbf":`+at(3600))), notYet},
		"iat in the future":          {sign(claims(own, at(3600), at(7200), "")), notYet},
		"exp is no number":           {sign(claims(own, at(0), `"soon"`, "")), malformed},
		"aud is a number":            {sign(claims("1", at(0), at(60), "")), malformed},
		"payload is no JSON":         {sign("hello"), malformed},
		"text after the claims":      {sign(valid + "x"), malformed},
		"two objects":                {sign(valid + valid), malformed},
		"null":                       {sign("null"), malformed},
		"a list":                     {sign("[" + valid + "]"), malformed},
		"token in a token":           {sign(compact), malformed},
		"token in a token, twice":    {sign(sign(compact)), malformed},
		"encrypted":                  {string(encrypted), malformed},
		"signature of another token": {compact[:strings.LastIndex(compact, ".")] + other[strings.LastIndex(other, "."):], []error{ErrInvalidSignature}},
		"no compact form": {fmt.Sprintf(`{"payload":%q,"protected":%q,"signature":"AAAA"}`,
			base64.RawURLEncoding.EncodeToString([]byte(valid)), base64.RawURLEncoding.EncodeToString([]byte(header))), malformed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := v.Verify(context.Background(), tc.token)
			if (err == nil) != (tc.want == nil) {
				t.Fatalf("Verify = %v, want %v", err, tc.want)
			}
			expectExactly(t, err, all, tc.want...)
		})
	}
}

// expectExactly fails unless err wraps those of all that are in want and no others.
func expectExactly(t *testing.T, err error, all []error, want ...error) {
	t.Helper()
	for _, sentinel := range all {
		expected := false
		for _, w := range want {
			expected = expected || w == sentinel
		}
		if errors.Is(err, sentinel) != expected {
			t.Errorf("error %v: errors.Is(%v) = %v, want %v", err, sentinel, !expected, expected)
		}
	}
}

func TestNewVerifierRequiresAClock(t *testing.T) {
	t.Parallel()

	cfg := ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: "https://idp.example.com/jwks"}
	if v, err := NewVerifier(t.Context(), cfg, nil); err == nil || v != nil {
		t.Errorf("NewVerifier without a clock = %v, %v, want an error", v, err)
	}
}
