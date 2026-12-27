// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// The header alone can rule out that a token is an ID token this package can judge.
func TestVerifyChecksTheHeader(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	for name, tc := range map[string]struct {
		members string
		want    error
	}{
		"no typ":                  {``, nil},
		"JWT":                     {`,"typ":"JWT"`, nil},
		"lower case jwt":          {`,"typ":"jwt"`, nil},
		"application/jwt":         {`,"typ":"application/jwt"`, nil},
		"empty typ":               {`,"typ":""`, nil},
		"a value of the provider": {`,"typ":"ID"`, nil},
		"ID token":                {`,"typ":"id_token+jwt"`, nil},
		"ID token, full type":     {`,"typ":"application/id_token+jwt"`, nil},
		"ID token, mixed case":    {`,"typ":"Application/ID_Token+JWT"`, nil},
		"nearly an ID token":      {`,"typ":"x-id_token+jwt"`, ErrMalformedToken},
		"logout token":            {`,"typ":"logout+jwt"`, ErrMalformedToken},
		"access token":            {`,"typ":"at+jwt"`, ErrMalformedToken},
		"access token, full type": {`,"typ":"application/at+jwt"`, ErrMalformedToken},
		"access token, mixed":     {`,"typ":"AT+JWT"`, ErrMalformedToken},
		"security event":          {`,"typ":"secevent+jwt"`, ErrMalformedToken},
		"unknown extension":       {`,"crit":["example"],"example":true`, ErrMalformedToken},
		"registered extension":    {`,"crit":["b64"],"b64":true`, ErrMalformedToken},
		"registered parameter":    {`,"crit":["alg"]`, ErrMalformedToken},
		"absent extension":        {`,"crit":["example"]`, ErrMalformedToken},
		"empty crit":              {`,"crit":[]`, ErrMalformedToken},
		"null crit":               {`,"crit":null`, ErrMalformedToken},
		"crit that is no array":   {`,"crit":"example"`, ErrMalformedToken},
		"null after a list":       {`,"crit":["example"],"crit":null`, ErrMalformedToken},
		"list after null":         {`,"crit":null,"crit":["example"]`, ErrMalformedToken},
		"escaped name":            {`,"\u0063rit":null`, ErrMalformedToken},
		"another case of crit":    {`,"CRIT":["example"]`, nil},
		"unknown parameter":       {`,"example":true`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token := env.signTokenWithHeader(t, fmt.Sprintf(`{"alg":"RS256","kid":%q%s}`, env.kid, tc.members))
			if _, err := v.Verify(context.Background(), token); !errors.Is(err, tc.want) {
				t.Errorf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

// A token refused for its header fetches no keys and says nothing about the
// provider, even while the keys cannot be had.
func TestVerifyChecksTheHeaderBeforeTheKeys(t *testing.T) {
	inBubble(t, func(t *testing.T, env *testEnv) {
		jwks := newScriptedJWKS(t, publicSetFor(t, env.privKey, env.kid))
		jwks.answer(http.StatusServiceUnavailable)
		v := env.newVerifierTo(t, jwks.srv, "", jwksHTTPTimeout)
		synctest.Sleep(time.Second)
		all := append([]error{ErrMalformedToken}, availabilityErrors...)
		refuse := func() {
			t.Helper()
			before := jwks.requests()
			for _, members := range []string{`"crit":null`, `"crit":["example"]`, `"typ":"logout+jwt"`, `"typ":"at+jwt"`} {
				token := env.signTokenWithHeader(t, `{"alg":"RS256","kid":"unknown",`+members+`}`)
				expectExactly(t, verifyError(v, token), all, ErrMalformedToken)
			}
			jwks.expectRequests(t, before)
		}
		refuse()

		jwks.answer(http.StatusOK)
		expectVerified(t, v, env.signToken(t, nil))
		refuse()
	})
}

// Logout tokens need not state their type; their event gives them away.
func TestVerifyRefusesAnUntypedLogoutToken(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	v := env.newVerifier(t, ProviderConfig{})
	for name, tc := range map[string]struct {
		events any
		want   error
	}{
		"logout event":         {map[string]any{backchannelLogoutEvent: map[string]any{}}, ErrMalformedToken},
		"logout event is null": {map[string]any{backchannelLogoutEvent: nil}, ErrMalformedToken},
		"another event":        {map[string]any{"https://example.com/event": map[string]any{}}, nil},
		"not an object":        {"party", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token := env.signToken(t, func(tok jwt.Token) { _ = tok.Set("events", tc.events) })
			if _, err := v.Verify(context.Background(), token); !errors.Is(err, tc.want) {
				t.Errorf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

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
