// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	test_common "github.com/gonewx/wicket/test/common"
)

// forgedIdentityTokenHint signs an identity token for an existing client
// ("roclient") with a freshly generated key the validator does not know, so
// only the signature makes it invalid.
func forgedIdentityTokenHint(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	token, err := jwt.NewBuilder().
		Issuer(tokenTestIssuer).
		Audience([]string{"roclient"}).
		Subject("bob").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	require.NoError(t, err)
	signingKey, err := jwk.Import(key)
	require.NoError(t, err)
	require.NoError(t, jwk.AssignKeyID(signingKey))
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey))
	require.NoError(t, err)
	return string(signed)
}

// expiredIdentityTokenHint issues a correctly signed identity token for
// "roclient" an hour in the past, so its exp lies well before the wall clock.
func expiredIdentityTokenHint(t *testing.T, sub string) string {
	t.Helper()
	issueClock := test_common.NewStubClock()
	issuedAt := time.Now().Add(-time.Hour)
	issueClock.NowFunc = func() time.Time { return issuedAt }

	signer := createTokenCreatorWithClock(nil, issueClock)
	signed, err := signer.CreateToken(context.Background(), createIdentityToken("roclient", sub))
	require.NoError(t, err)
	return signed
}

func TestIdentityTokenHint_forged_signature_without_client_id_carries_no_client(t *testing.T) {
	r := require.New(t)

	validator := createTokenValidator()

	result, err := validator.ValidateIdentityToken(context.Background(), forgedIdentityTokenHint(t), "", false)
	r.NoError(err)
	r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
	r.Nil(result.Client)
}

func TestIdentityTokenHint_expired_without_lifetime_validation_is_accepted(t *testing.T) {
	r := require.New(t)

	validator := createTokenValidator()

	result, err := validator.ValidateIdentityToken(context.Background(), expiredIdentityTokenHint(t, "bob"), "", false)
	r.NoError(err)
	r.NoError(result.Error)
	r.NotNil(result.Client)
	r.Equal("roclient", result.Client.ClientId)

	var sub *claims.Claim
	for _, c := range result.Claims {
		if c.Type == wicket.JwtClaimTypesSubject {
			sub = c
		}
	}
	r.NotNil(sub)
	r.Equal("bob", sub.Value)
}

func TestIdentityTokenHint_expired_with_lifetime_validation_is_rejected(t *testing.T) {
	r := require.New(t)

	validator := createTokenValidator()

	result, err := validator.ValidateIdentityToken(context.Background(), expiredIdentityTokenHint(t, "bob"), "", true)
	r.NoError(err)
	r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsExpiredToken)
	r.Nil(result.Client)
}

// Skipping the lifetime checks must keep the issuer check: a token signed with
// the validator's own key but naming another issuer is still invalid.
func TestIdentityTokenHint_without_lifetime_validation_still_checks_issuer(t *testing.T) {
	r := require.New(t)

	token := createIdentityToken("roclient", "bob")
	token.Issuer = "https://other-issuer.wicket.test"
	signed, err := createDefaultTokenCreator(nil).CreateToken(context.Background(), token)
	r.NoError(err)

	validator := createTokenValidator()

	result, err := validator.ValidateIdentityToken(context.Background(), signed, "", false)
	r.NoError(err)
	r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
	r.Nil(result.Client)
}

// Skipping the lifetime checks must keep the audience check: a correctly signed
// roclient token validated for another existing client is still invalid.
func TestIdentityTokenHint_without_lifetime_validation_still_checks_audience(t *testing.T) {
	r := require.New(t)

	signed, err := createDefaultTokenCreator(nil).CreateToken(context.Background(), createIdentityToken("roclient", "bob"))
	r.NoError(err)

	validator := createTokenValidator()

	result, err := validator.ValidateIdentityToken(context.Background(), signed, "codeclient", false)
	r.NoError(err)
	r.ErrorIs(result.Error, wicket.ProtectedResourceErrorsInvalidToken)
	r.Nil(result.Client)
}
