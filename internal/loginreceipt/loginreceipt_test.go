// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package loginreceipt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

const issuer = "https://id.example"

var start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// material is key material a test can change.
type material struct {
	credential *tokens.SigningCredentials
	signErr    error
	published  []*models.SecurityKeyInfo
	readErr    error
}

func (m *material) GetSigningCredentials(context.Context, []string) (*tokens.SigningCredentials, error) {
	return m.credential, m.signErr
}

func (m *material) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return m.published, m.readErr
}

func (m *material) rotate(t *testing.T, kid string) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	m.credential = &tokens.SigningCredentials{Key: key, Algorithm: "ES256", Kid: kid}
	m.published = append(m.published, &models.SecurityKeyInfo{Key: key.Public(), SigningAlgorithm: "ES256", KeyId: kid})
	return key
}

func parameters() url.Values {
	return url.Values{"client_id": {"web"}, "prompt": {"login"}, "suppressed_prompt": {"login"}}
}

func issue(t *testing.T, receipts *loginreceipt.Receipts) string {
	t.Helper()
	receipt, err := receipts.Issue(context.Background(), issuer, loginreceipt.NewContent(start, 1000, "alice"), parameters())
	require.NoError(t, err)
	return receipt
}

// read reads values with the receipts given.
func read(receipts *loginreceipt.Receipts, issuer string, at time.Time, values url.Values, received ...string) (loginreceipt.Content, string, error) {
	values[loginreceipt.Parameter] = received
	return receipts.Read(context.Background(), issuer, values, at)
}

func TestReceiptCarriesTheEntry(t *testing.T) {
	keys := &material{}
	keys.rotate(t, "first")
	receipts := loginreceipt.New(keys, nil)
	receipt := issue(t, receipts)

	content, state, err := read(receipts, issuer, start.Add(29*time.Minute+59*time.Second), parameters(), receipt)
	require.NoError(t, err)
	require.Equal(t, loginreceipt.StateValid, state)
	require.Equal(t, start.Unix(), content.IssuedAt)
	require.Equal(t, int64(1000), content.PreviousAuthenticationTime)
	require.True(t, content.IssuedTo("alice"))
	require.False(t, content.IssuedTo("bob"))
	require.False(t, content.IssuedTo(""))

	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(receipt, ".")[1])
	require.NoError(t, err)
	require.NotContains(t, string(raw), "alice")
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	for _, name := range []string{"sub", "aud", "exp"} {
		require.NotContains(t, claims, name)
	}
	anonymous := loginreceipt.NewContent(start, 0, "")
	require.False(t, anonymous.IssuedTo(""))
}

func TestReceiptIsNotAccepted(t *testing.T) {
	keys := &material{}
	first := keys.rotate(t, "first")
	receipts := loginreceipt.New(keys, nil)
	receipt := issue(t, receipts)
	segments := strings.Split(receipt, ".")
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)

	sign := func(typ string, key any, algorithm jwa.SignatureAlgorithm) string {
		headers := jws.NewHeaders()
		if typ != "" {
			require.NoError(t, headers.Set(jws.TypeKey, typ))
		}
		require.NoError(t, headers.Set(jws.KeyIDKey, "first"))
		signed, err := jws.Sign(payload, jws.WithKey(algorithm, key, jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		return string(signed)
	}
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	several, err := jws.Sign(payload, jws.WithJSON(), jws.WithKey(jwa.ES256(), first), jws.WithKey(jwa.ES256(), stranger))
	require.NoError(t, err)
	flattened, err := jws.Sign(payload, jws.WithJSON(), jws.WithKey(jwa.ES256(), first))
	require.NoError(t, err)
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"login-entry-receipt+jws","alg":"none"}`)) + "." + segments[1] + "."

	other := parameters()
	other.Set("client_id", "other")
	added := parameters()
	added.Set("max_age", "0")
	cases := map[string]struct {
		values   url.Values
		issuer   string
		at       time.Duration
		received []string
		want     string
	}{
		"as issued":            {received: []string{receipt}, want: loginreceipt.StateValid},
		"signed again":         {received: []string{sign("login-entry-receipt+jws", first, jwa.ES256())}, want: loginreceipt.StateValid},
		"none":                 {want: loginreceipt.StateMissing},
		"twice":                {received: []string{receipt, receipt}, want: loginreceipt.StateRepeated},
		"empty":                {received: []string{""}, want: loginreceipt.StateNotVerified},
		"garbage":              {received: []string{"a.b.c"}, want: loginreceipt.StateNotVerified},
		"another client":       {values: other, received: []string{receipt}, want: loginreceipt.StateOtherParameters},
		"another parameter":    {values: added, received: []string{receipt}, want: loginreceipt.StateOtherParameters},
		"another issuer":       {issuer: "https://other.example", received: []string{receipt}, want: loginreceipt.StateNotVerified},
		"expired":              {at: 30 * time.Minute, received: []string{receipt}, want: loginreceipt.StateExpired},
		"typed as a token":     {received: []string{sign("JWT", first, jwa.ES256())}, want: loginreceipt.StateNotVerified},
		"without a type":       {received: []string{sign("", first, jwa.ES256())}, want: loginreceipt.StateNotVerified},
		"signed by a stranger": {received: []string{sign("login-entry-receipt+jws", stranger, jwa.ES256())}, want: loginreceipt.StateNotVerified},
		"symmetric":            {received: []string{sign("login-entry-receipt+jws", []byte("0123456789abcdef0123456789abcdef"), jwa.HS256())}, want: loginreceipt.StateNotVerified},
		"unsigned":             {received: []string{unsigned}, want: loginreceipt.StateNotVerified},
		"several signatures":   {received: []string{string(several)}, want: loginreceipt.StateNotVerified},
		"JSON serialization":   {received: []string{string(flattened)}, want: loginreceipt.StateNotVerified},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.values == nil {
				tc.values = parameters()
			}
			if tc.issuer == "" {
				tc.issuer = issuer
			}
			content, state, err := read(receipts, tc.issuer, start.Add(tc.at), tc.values, tc.received...)
			require.NoError(t, err)
			require.Equal(t, tc.want, state)
			if state != loginreceipt.StateValid {
				require.Zero(t, content)
			}
		})
	}
}

func TestReceiptAcrossKeysAndInstances(t *testing.T) {
	keys := &material{}
	keys.rotate(t, "first")
	receipts := loginreceipt.New(keys, nil)
	receipt := issue(t, receipts)
	state := func(receipts *loginreceipt.Receipts) string {
		_, state, err := read(receipts, issuer, start, parameters(), receipt)
		require.NoError(t, err)
		return state
	}
	require.Equal(t, loginreceipt.StateValid, state(loginreceipt.New(&material{published: keys.published}, nil)))
	stranger := &material{}
	stranger.rotate(t, "first")
	require.Equal(t, loginreceipt.StateNotVerified, state(loginreceipt.New(stranger, nil)))

	keys.rotate(t, "second")
	require.Equal(t, loginreceipt.StateValid, state(receipts), "the key is still published")
	keys.published = keys.published[1:]
	require.Equal(t, loginreceipt.StateNotVerified, state(receipts), "the key is gone")
	// A published key that cannot be used does not hide the others.
	receipt = issue(t, receipts)
	keys.published = append([]*models.SecurityKeyInfo{nil, {Key: []byte("shared"), SigningAlgorithm: "HS256"}, {Key: "junk"}}, keys.published...)
	require.Equal(t, loginreceipt.StateValid, state(receipts))
}

func TestReceiptWhileKeysAreUnavailable(t *testing.T) {
	keys := &material{}
	key := keys.rotate(t, "first")
	receipts := loginreceipt.New(keys, nil)
	receipt := issue(t, receipts)
	credential, published := keys.credential, keys.published

	for name, fail := range map[string]func(){
		"signing fails":       func() { keys.signErr = errors.New("unavailable") },
		"no credential":       func() { keys.credential = nil },
		"no key":              func() { keys.credential = &tokens.SigningCredentials{Algorithm: "ES256"} },
		"unknown algorithm":   func() { keys.credential = &tokens.SigningCredentials{Key: key, Algorithm: "XS256"} },
		"no published key":    func() { keys.published = nil },
		"other published key": func() { other := &material{}; other.rotate(t, "first"); keys.published = other.published },
		"keys not readable":   func() { keys.published, keys.readErr = nil, errors.New("unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			keys.credential, keys.published, keys.signErr, keys.readErr = credential, published, nil, nil
			fail()
			issued, err := receipts.Issue(context.Background(), issuer, loginreceipt.NewContent(start, 0, ""), parameters())
			require.Error(t, err)
			require.Empty(t, issued)
			if keys.readErr != nil || keys.published == nil {
				_, _, err = read(receipts, issuer, start, parameters(), receipt)
				require.Error(t, err)
				// Without a receipt no key is needed.
				_, state, err := read(receipts, issuer, start, parameters())
				require.NoError(t, err)
				require.Equal(t, loginreceipt.StateMissing, state)
			}
		})
	}
}

func TestReceiptWithAProcessKey(t *testing.T) {
	first := loginreceipt.New(&material{signErr: errors.New("not asked")}, []byte("0123456789abcdef0123456789abcdef"))
	second := loginreceipt.New(nil, []byte("fedcba9876543210fedcba9876543210"))
	receipt := issue(t, first)
	_, state, err := read(first, issuer, start, parameters(), receipt)
	require.NoError(t, err)
	require.Equal(t, loginreceipt.StateValid, state)
	_, state, err = read(second, issuer, start, parameters(), receipt)
	require.NoError(t, err)
	require.Equal(t, loginreceipt.StateNotVerified, state)
}
