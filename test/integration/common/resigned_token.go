// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket/models"
)

// TokenSigner signs JWTs the server takes for its own, as another instance of
// the same deployment does.
type TokenSigner struct {
	key       *rsa.PrivateKey
	keyId     string
	algorithm jwa.SignatureAlgorithm
}

// AddTokenSigner publishes a new validation key with the pipeline, which must
// not be initialized yet, and returns the signer holding its private part.
func (p *WicketPipeline) AddTokenSigner(t testing.TB, algorithm jwa.SignatureAlgorithm) *TokenSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &TokenSigner{key: key, keyId: "other-instance", algorithm: algorithm}
	p.AddValidationKey([]*models.SecurityKeyInfo{{
		Key:              crypto.PublicKey(key.Public()),
		KeyId:            s.keyId,
		SigningAlgorithm: algorithm.String(),
	}})
	return s
}

// Resign returns token with changes applied to its claims, signed anew.
func (s *TokenSigner) Resign(t testing.TB, token string, changes map[string]any) string {
	t.Helper()
	message, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(message.Payload())))
	decoder.UseNumber()
	if err := decoder.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	maps.Copy(claims, changes)
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	header := jws.NewHeaders()
	typ, _ := message.Signatures()[0].ProtectedHeaders().Type()
	if err := header.Set(jws.TypeKey, typ); err != nil {
		t.Fatal(err)
	}
	if err := header.Set(jws.KeyIDKey, s.keyId); err != nil {
		t.Fatal(err)
	}
	signed, err := jws.Sign(payload, jws.WithKey(s.algorithm, s.key, jws.WithProtectedHeaders(header)))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// ClockSkewCase is a token whose times differ from the clock of the server.
type ClockSkewCase struct {
	Name string
	// Changes are the claims given the current time in seconds.
	Changes  func(now int64) map[string]any
	Accepted bool
}

// ClockSkewCases are the times every endpoint reading an access token of the
// server has to agree on.
func ClockSkewCases() []ClockSkewCase {
	both := func(ahead int64) func(int64) map[string]any {
		return func(now int64) map[string]any { return map[string]any{"iat": now + ahead, "nbf": now + ahead} }
	}
	return []ClockSkewCase{
		{"not ahead", both(0), true},
		{"2 seconds ahead", both(2), true},
		{"55 seconds ahead", both(55), true},
		{"iat 65 seconds ahead", func(now int64) map[string]any { return map[string]any{"iat": now + 65} }, false},
		{"nbf 65 seconds ahead", func(now int64) map[string]any { return map[string]any{"nbf": now + 65} }, false},
		{"expired for 2 seconds", func(now int64) map[string]any { return map[string]any{"exp": now - 2} }, false},
		{"expired for 30 seconds", func(now int64) map[string]any { return map[string]any{"exp": now - 30} }, false},
	}
}
