// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	"github.com/gonewx/wicket/validators/models"
)

type customTokenRequest func(*validators_contexts.CustomTokenRequestValidationContext) error

func (f customTokenRequest) Validate(c *validators_contexts.CustomTokenRequestValidationContext) error {
	return f(c)
}

// An error of the custom validator refuses the request, also when the
// validator does not set one on the result.
func TestCustomTokenRequestValidatorErrorRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		set, returned, want error
	}{
		"accepts":          {nil, nil, nil},
		"returns an error": {nil, errors.New("down"), wicket.TokenErrorsInvalidRequest},
		"sets one":         {wicket.TokenErrorsInvalidGrant, nil, wicket.TokenErrorsInvalidGrant},
		"sets and returns": {wicket.TokenErrorsInvalidGrant, errors.New("down"), wicket.TokenErrorsInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) {
			validator := &TokenRequestValidator{Logger: slog.New(slog.DiscardHandler), CustomRequestValidator: customTokenRequest(func(c *validators_contexts.CustomTokenRequestValidationContext) error {
				c.Result.Error = tc.set
				return tc.returned
			})}
			result, err := validator.runValidation(context.Background(), func(context.Context, url.Values) (*models.TokenRequestValidationResult, error) {
				return models.NewTokenRequestValidationResult(nil), nil
			}, nil)
			if err != nil || !errors.Is(result.Error, tc.want) || (result.Error == nil) != (tc.want == nil) {
				t.Errorf("%v, %v", result.Error, err)
			}
		})
	}
}
