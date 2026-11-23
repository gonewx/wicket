// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
)

const cleanupTestAudience = "cleanup-api"

// cleanupSignedJwt signs a JWT for the token validator's issuer with an RSA
// key and returns it together with the key.
func cleanupSignedJwt(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.NewBuilder().
		Issuer(tokenTestIssuer).
		Audience([]string{cleanupTestAudience}).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := jwk.Import(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := jwk.AssignKeyID(signingKey); err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed), key
}

func cleanupBogusKey(t *testing.T) *models.SecurityKeyInfo {
	t.Helper()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &models.SecurityKeyInfo{Key: other, SigningAlgorithm: "bogus-alg"}
}

func TestParseJwtCleanupValidAlgorithm(t *testing.T) {
	v := createTokenValidator()
	token, key := cleanupSignedJwt(t)
	keys := []*models.SecurityKeyInfo{{Key: key, SigningAlgorithm: "RS256"}}

	if _, err := v.parseJwt(token, keys, cleanupTestAudience, true); err != nil {
		t.Fatalf("parseJwt with RS256 key = %v; want success", err)
	}
}

func TestParseJwtCleanupInvalidAlgorithmReturnsError(t *testing.T) {
	v := createTokenValidator()
	token, key := cleanupSignedJwt(t)
	keys := []*models.SecurityKeyInfo{
		{Key: key, SigningAlgorithm: "RS256"},
		cleanupBogusKey(t),
	}

	_, err := v.parseJwt(token, keys, cleanupTestAudience, true)
	if err == nil {
		t.Fatal("parseJwt with a bogus-alg key = nil error; want an error")
	}
	if !strings.Contains(err.Error(), "bogus-alg") {
		t.Fatalf("parseJwt error = %q; want it to name bogus-alg", err)
	}
}

// A validation key with an unknown algorithm is a server-side configuration
// fault no token can cause: validateJwt surfaces it as an error, not as
// invalid_token.
func TestValidateJwtCleanupInvalidAlgorithmIsError(t *testing.T) {
	v := createTokenValidator()
	token, key := cleanupSignedJwt(t)
	keys := []*models.SecurityKeyInfo{
		{Key: key, SigningAlgorithm: "RS256"},
		cleanupBogusKey(t),
	}

	result, err := v.validateJwt(context.Background(), token, keys, true, cleanupTestAudience)
	if err == nil {
		t.Fatalf("validateJwt result = %+v, error = nil; want an error", result)
	}
	if result != nil {
		t.Fatalf("validateJwt result = %+v; want nil", result)
	}
	if !errors.Is(err, errValidationKeySetup) || !strings.Contains(err.Error(), "bogus-alg") {
		t.Fatalf("validateJwt error = %v; want a key setup error naming bogus-alg", err)
	}
}

// A validation key jwk.Import cannot accept is likewise a key setup error, and
// the import error stays reachable through the cause chain.
func TestValidateJwtCleanupUnimportableKeyIsError(t *testing.T) {
	v := createTokenValidator()
	token, key := cleanupSignedJwt(t)
	keys := []*models.SecurityKeyInfo{
		{Key: key, SigningAlgorithm: "RS256"},
		{Key: struct{}{}, SigningAlgorithm: "RS256"},
	}

	_, importErr := jwk.Import(struct{}{})
	if importErr == nil {
		t.Fatal("jwk.Import(struct{}{}) = nil error; the fixture needs an unimportable key")
	}

	result, err := v.validateJwt(context.Background(), token, keys, true, cleanupTestAudience)
	if err == nil || result != nil {
		t.Fatalf("validateJwt result = %+v, error = %v; want nil result and an error", result, err)
	}
	if !errors.Is(err, errValidationKeySetup) {
		t.Fatalf("validateJwt error = %v; want errValidationKeySetup", err)
	}
	causes, ok := err.(interface{ Unwrap() []error })
	if !ok || len(causes.Unwrap()) != 2 || causes.Unwrap()[1].Error() != importErr.Error() {
		t.Fatalf("validateJwt error = %v; want the import cause %q kept", err, importErr)
	}
}

// A token signed by a key the validator does not know is still the token's own
// failure: invalid_token, no error.
func TestValidateJwtCleanupWrongSignatureIsInvalidToken(t *testing.T) {
	v := createTokenValidator()
	token, _ := cleanupSignedJwt(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := []*models.SecurityKeyInfo{{Key: other, SigningAlgorithm: "RS256"}}

	result, err := v.validateJwt(context.Background(), token, keys, true, cleanupTestAudience)
	if err != nil {
		t.Fatalf("validateJwt error = %v; want nil", err)
	}
	if result == nil || !errors.Is(result.Error, wicket.ProtectedResourceErrorsInvalidToken) {
		t.Fatalf("validateJwt result = %+v; want invalid_token", result)
	}
}
