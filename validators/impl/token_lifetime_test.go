// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// TestOwnTokensTolerateAnIssuerClockAhead validates tokens issued by an
// instance whose clock differs from the one of the validator.
func TestOwnTokensTolerateAnIssuerClockAhead(t *testing.T) {
	client := storage_models.NewClient()
	client.ClientId = "roclient"

	for _, tc := range []struct {
		name string
		// ahead is how far the clock of the issuer is ahead.
		ahead    time.Duration
		lifetime int
		want     error
	}{
		{"same clock", 0, 600, nil},
		{"2 seconds ahead", 2 * time.Second, 600, nil},
		{"55 seconds ahead", 55 * time.Second, 600, nil},
		{"60 seconds ahead", 60 * time.Second, 600, nil},
		{"61 seconds ahead", 61 * time.Second, 600, wicket.ProtectedResourceErrorsInvalidToken},
		{"65 seconds ahead", 65 * time.Second, 600, wicket.ProtectedResourceErrorsInvalidToken},
		{"last second", -599 * time.Second, 600, nil},
		{"just expired", -600 * time.Second, 600, wicket.ProtectedResourceErrorsExpiredToken},
		{"expired for 2 seconds", -602 * time.Second, 600, wicket.ProtectedResourceErrorsExpiredToken},
		{"expired for 30 seconds", -630 * time.Second, 600, wicket.ProtectedResourceErrorsExpiredToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := config_options.NewWicketOptions()
			options.IssuerUri = tokenTestIssuer
			creator := createTokenCreatorWithClock(options, fixedTestClock{now: tokenTestNow.Add(tc.ahead)})

			accessToken := createAccessToken(client, "valid", tc.lifetime, []string{"read"})
			accessToken.CreationTime = tokenTestNow.Add(tc.ahead)
			access, err := creator.CreateToken(context.Background(), accessToken)
			require.NoError(t, err)
			result, err := createTokenValidator().ValidateAccessToken(context.Background(), access, "")
			require.NoError(t, err)
			require.Equal(t, tc.want, result.Error, "access token")

			identityToken := createIdentityToken("roclient", "valid")
			identityToken.CreationTime = tokenTestNow.Add(tc.ahead)
			identityToken.Lifetime = tc.lifetime
			identity, err := creator.CreateToken(context.Background(), identityToken)
			require.NoError(t, err)
			result, err = createTokenValidator().ValidateIdentityToken(context.Background(), identity, "roclient", true)
			require.NoError(t, err)
			require.Equal(t, tc.want, result.Error, "identity token")

			result, err = createTokenValidator().ValidateIdentityToken(context.Background(), identity, "roclient", false)
			require.NoError(t, err)
			require.NoError(t, result.Error, "identity token used as a hint")
		})
	}
}
