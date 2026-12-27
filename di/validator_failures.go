// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"errors"
	"net/url"

	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// The validators of the core hand on the result of a validator of the host as it
// is. The types below turn one that says the validator could not decide into an
// error, which the endpoints answer as a server error.

type unavailableTokenValidator struct{ validators.TokenValidator }

func (v unavailableTokenValidator) ValidateAccessToken(ctx context.Context, token string, expectedScope string) (*validators_models.TokenValidationResult, error) {
	return tokenResult(v.TokenValidator.ValidateAccessToken(ctx, token, expectedScope))
}

func (v unavailableTokenValidator) ValidateIdentityToken(ctx context.Context, token string, clientId string, validateLifetime bool) (*validators_models.TokenValidationResult, error) {
	return tokenResult(v.TokenValidator.ValidateIdentityToken(ctx, token, clientId, validateLifetime))
}

func tokenResult(result *validators_models.TokenValidationResult, err error) (*validators_models.TokenValidationResult, error) {
	if err == nil && result != nil && result.ValidationResult != nil && errors.Is(result.Error, validators.ErrUnavailable) {
		return nil, validators.ErrUnavailable
	}
	return result, err
}

type unavailableTokenRequestValidator struct {
	validators.TokenRequestValidator
}

func (v unavailableTokenRequestValidator) ValidateRequest(ctx context.Context, parameters url.Values, client *validators_models.ClientSecretValidationResult) (*validators_models.TokenRequestValidationResult, error) {
	result, err := v.TokenRequestValidator.ValidateRequest(ctx, parameters, client)
	if err == nil && result != nil && result.ValidationResult != nil && errors.Is(result.Error, validators.ErrUnavailable) {
		return nil, validators.ErrUnavailable
	}
	return result, err
}
