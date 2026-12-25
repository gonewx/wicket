// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type hintKeys struct {
	services.KeyMaterialService
	published []*models.SecurityKeyInfo
	err       error
}

func (k hintKeys) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return k.published, k.err
}

type hintTokens struct {
	validators.TokenValidator
	calls int
}

func (v *hintTokens) ValidateIdentityToken(context.Context, string, string, bool) (*validators_models.TokenValidationResult, error) {
	v.calls++
	return &validators_models.TokenValidationResult{ValidationResult: &validators_models.ValidationResult{Error: wicket.ProtectedResourceErrorsInvalidToken}}, nil
}

type acceptedRequest struct{}

func (acceptedRequest) Validate(_ context.Context, values url.Values, _ *claims.ClaimsPrincipal, _ validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	return validators_models.NewAuthorizeRequestValidationResult(&validators_models.ValidatedAuthorizeRequest{
		ValidatedRequest: &validators_models.ValidatedRequest{Raw: values, ClientId: "web"},
	})
}

// TestHintWithoutValidationKeySource: only a set of keys that was read and is
// empty makes a hint invalid by itself.
func TestHintWithoutValidationKeySource(t *testing.T) {
	const secret = "store-detail"
	for name, tc := range map[string]struct {
		keys      hintKeys
		want      error
		validated int
	}{
		"no keys":           {keys: hintKeys{}, want: wicket.AuthorizeErrorsLoginRequired},
		"keys not readable": {keys: hintKeys{err: errors.New(secret)}, want: wicket.AuthorizeErrorsServerError},
		"keys after all":    {keys: hintKeys{published: []*models.SecurityKeyInfo{{}}}, want: wicket.AuthorizeErrorsLoginRequired, validated: 1},
	} {
		tokens, logs := &hintTokens{}, &bytes.Buffer{}
		options := config_options.NewWicketOptions()
		v := NewAuthorizeLoginEvidenceValidator(acceptedRequest{}, tc.keys, []byte("key"), tokens, nil, nil, options, slog.New(slog.NewTextHandler(logs, nil)))
		v.ServeWithoutValidationKeySource()
		result := v.Validate(t.Context(), url.Values{wicket.AuthorizeRequestIdTokenHint: {"hint"}}, nil, validators.AuthorizeRequestPhaseEntry)
		require.ErrorIs(t, result.Error, tc.want, name)
		require.Equal(t, tc.validated, tokens.calls, name)
		require.NotContains(t, logs.String(), secret, name)
	}
}
