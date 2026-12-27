// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type failingRefreshTokens struct {
	services.RefreshTokenService
	err error
}

func (s failingRefreshTokens) ValidateRefreshToken(context.Context, string, *storage_models.Client) *validators_models.TokenValidationResult {
	result := validators_models.NewTokenValidationResult()
	result.Error = s.err
	return result
}

// A store or a key that fails while the caller waits is a fault of the server,
// also when the failure calls itself a cancellation.
func TestFailuresOfTheServerAreLoggedAtError(t *testing.T) {
	t.Parallel()

	for name, failure := range map[string]error{"unavailable": errors.New("store unavailable"), "canceled": context.Canceled} {
		for message, run := range map[string]func(t *testing.T, logger *slog.Logger){
			"Refresh token validation failed. infrastructure error": func(t *testing.T, logger *slog.Logger) {
				f := newTokenGrantFixture(t)
				f.validator.Logger = logger
				f.validator.RefreshTokenService = failingRefreshTokens{err: failure}
				parameters := url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypeRefreshToken}, wicket.TokenRequestRefreshToken: {"handle"}}
				_, err := f.validator.ValidateRequest(context.Background(), parameters, grantTestSecretResult(t, "roclient"))
				require.ErrorIs(t, err, failure)
			},
			"Error getting validation keys": func(t *testing.T, logger *slog.Logger) {
				v := createTokenValidator(withTokenValidatorKeys(hintKeys{err: failure}))
				v.logger = logger
				_, err := v.ValidateAccessToken(context.Background(), "a.b.c", "")
				require.ErrorIs(t, err, failure)
			},
			"No validate keys": func(t *testing.T, logger *slog.Logger) {
				v := createTokenValidator(withTokenValidatorKeys(hintKeys{err: failure}))
				v.logger = logger
				_, err := v.ValidateIdentityToken(context.Background(), "a.b.c", "roclient", true)
				require.ErrorIs(t, err, failure)
			},
			"id_token_hint cannot be validated": func(t *testing.T, logger *slog.Logger) {
				v := NewAuthorizeLoginEvidenceValidator(acceptedRequest{}, hintKeys{err: failure}, []byte("key"), &hintTokens{}, nil, nil, config_options.NewWicketOptions(), logger)
				v.ServeWithoutValidationKeySource()
				result := v.Validate(context.Background(), url.Values{wicket.AuthorizeRequestIdTokenHint: {"hint"}}, nil, validators.AuthorizeRequestPhaseEntry)
				require.ErrorIs(t, result.Error, wicket.AuthorizeErrorsServerError)
			},
			"Login receipt cannot be verified": func(t *testing.T, logger *slog.Logger) {
				options := config_options.NewWicketOptions()
				options.IssuerUri = tokenTestIssuer
				receipt, err := loginreceipt.New(nil, []byte("key")).Issue(context.Background(), tokenTestIssuer, loginreceipt.NewContent(tokenTestNow, 0, ""), url.Values{})
				require.NoError(t, err)
				v := NewAuthorizeLoginEvidenceValidator(acceptedRequest{}, hintKeys{err: failure}, nil, &hintTokens{}, fixedTestClock{now: tokenTestNow}, services_impl.NewIssuerNameService(options), options, logger)
				result := v.Validate(context.Background(), url.Values{loginreceipt.Parameter: {receipt}}, nil, validators.AuthorizeRequestPhaseInteractionReturn)
				require.ErrorIs(t, result.Error, wicket.AuthorizeErrorsServerError)
			},
		} {
			t.Run(message+"/"+name, func(t *testing.T) {
				t.Parallel()

				logs := &bytes.Buffer{}
				run(t, slog.New(slog.NewTextHandler(logs, nil)))
				if strings.Count(logs.String(), "level=ERROR msg=\""+message+"\"") != 1 {
					t.Errorf("log = %q, want one record %q at ERROR", logs, message)
				}
			})
		}
	}
}
