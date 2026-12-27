// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth/jwt"
)

// signedTokens signs any header and content with one key.
type signedTokens struct{ secret, claims string }

func newSignedTokens(t *testing.T) signedTokens {
	t.Helper()
	content, err := json.Marshal(map[string]any{"iss": testIssuer, "aud": testAudience, "sub": testSubject, "exp": time.Now().Add(time.Hour).Unix()})
	require.NoError(t, err)
	return signedTokens{secret: strings.Repeat("c", 64), claims: string(content)}
}

func (s signedTokens) sign(members, content string) string {
	encode := base64.RawURLEncoding.EncodeToString
	signed := encode([]byte(`{"alg":"HS256","kid":"`+testKid+`"`+members+`}`)) + "." + encode([]byte(content))
	mac := hmac.New(sha256.New, []byte(s.secret))
	fmt.Fprint(mac, signed)
	return signed + "." + encode(mac.Sum(nil))
}

// requireAnswer sends the token to a protected endpoint and validates it with
// and without the check of the signature.
func (s signedTokens) requireAnswer(t *testing.T, token string, accepted bool, want error) {
	t.Helper()
	keys := keySet(t, newSigningKey(t, s.secret, testKid))
	status := http.StatusUnauthorized
	if accepted {
		status = http.StatusOK
	}
	require.Equal(t, status, serve(t, newTestOptions(t, keys, nil), "Bearer "+token, protectedEndpoint()).Code)
	for _, signed := range []bool{true, false} {
		parameters := &jwt.TokenValidationParameters{ValidAudience: testAudience, Keys: keys, RequireSignedTokens: signed, ValidateLifetime: true}
		_, _, err := jwt.NewSecurityTokenHandler().ValidateToken(token, parameters)
		if accepted {
			require.NoError(t, err)
			continue
		}
		require.Error(t, err)
		if want != nil {
			require.ErrorIs(t, err, want)
		}
	}
}

func TestTokensWithCriticalHeadersAreRefused(t *testing.T) {
	t.Parallel()

	tokens := newSignedTokens(t)
	tests := map[string]struct {
		members  string
		accepted bool
		want     error
	}{
		"no crit":                {members: "", accepted: true},
		"extension without crit": {members: `,"example":1`, accepted: true},
		"other letter case":      {members: `,"CRIT":["example"],"example":1`, accepted: true},
		"extension":              {members: `,"crit":["example"],"example":1`, want: jwt.ErrTokenCriticalHeader},
		"extension left out":     {members: `,"crit":["example"]`, want: jwt.ErrTokenCriticalHeader},
		"registered name":        {members: `,"crit":["alg"]`, want: jwt.ErrTokenCriticalHeader},
		"name twice":             {members: `,"crit":["example","example"],"example":1`, want: jwt.ErrTokenCriticalHeader},
		"b64":                    {members: `,"crit":["b64"],"b64":true`, want: jwt.ErrTokenCriticalHeader},
		"empty list":             {members: `,"crit":[]`, want: jwt.ErrTokenCriticalHeader},
		"null":                   {members: `,"crit":null`, want: jwt.ErrTokenCriticalHeader},
		"member twice":           {members: `,"crit":["example"],"crit":null,"example":1`, want: jwt.ErrTokenCriticalHeader},
		"text":                   {members: `,"crit":"example","example":1`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tokens.requireAnswer(t, tokens.sign(test.members, tokens.claims), test.accepted, test.want)
		})
	}
}

func TestTokensInsideTokensAreRefused(t *testing.T) {
	t.Parallel()

	tokens := newSignedTokens(t)
	for name, inner := range map[string]string{
		"access token":                  `,"typ":"at+jwt"`,
		"logout token":                  `,"typ":"logout+jwt"`,
		"logout token with a crit list": `,"typ":"logout+jwt","crit":["example"]`,
	} {
		for _, content := range []string{tokens.sign(inner, tokens.claims), " " + tokens.sign(inner, tokens.claims)} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				token := tokens.sign(`,"typ":"at+jwt","cty":"JWT"`, content)
				tokens.requireAnswer(t, token, false, nil)

				parameters := &jwt.TokenValidationParameters{Keys: keySet(t, newSigningKey(t, tokens.secret, testKid)), RequireSignedTokens: true}
				_, _, err := jwt.NewSecurityTokenHandler().ValidateToken(token, parameters)
				require.ErrorContains(t, err, "a token inside a token is not supported")
			})
		}
	}
}

func TestContentOfATokenIsOneObject(t *testing.T) {
	t.Parallel()

	tokens := newSignedTokens(t)
	tests := map[string]struct {
		content  string
		accepted bool
	}{
		"object after white space": {content: " \n" + tokens.claims, accepted: true},
		"nothing":                  {content: ""},
		"null":                     {content: "null"},
		"list":                     {content: "[]"},
		"text":                     {content: `"text"`},
		"two objects":              {content: tokens.claims + tokens.claims},
		"object and more":          {content: tokens.claims + "x"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token := tokens.sign(`,"typ":"at+jwt"`, test.content)
			tokens.requireAnswer(t, token, test.accepted, nil)

			// Without a check of any claim only the form of the content counts.
			unchecked := &jwt.TokenValidationParameters{Keys: keySet(t, newSigningKey(t, tokens.secret, testKid)), RequireSignedTokens: true, ValidateLifetime: true}
			_, _, err := jwt.NewSecurityTokenHandler().ValidateToken(token, unchecked)
			require.Equal(t, test.accepted, err == nil, "%v", err)
		})
	}
}
