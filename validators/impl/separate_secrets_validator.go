// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"github.com/gonewx/wicket/models"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// SeparateSecretsValidator hands the stored secrets of a client or an API
// resource to the wrapped validator one at a time and accepts the first
// success, so that a secret that cannot be read does not keep the others from
// working. A nil secret is skipped.
type SeparateSecretsValidator struct {
	inner validators.SecretsListValidator
}

var _ validators.SecretsListValidator = (*SeparateSecretsValidator)(nil)

// NewSeparateSecretsValidator wraps inner.
func NewSeparateSecretsValidator(inner validators.SecretsListValidator) *SeparateSecretsValidator {
	return &SeparateSecretsValidator{inner: inner}
}

// Validate returns the first success of the wrapped validator, or its answer
// to the last secret. Without any secret the wrapped validator is still asked
// once, with an empty list: a validator of the host may not depend on it.
func (v *SeparateSecretsValidator) Validate(secrets []*storage_models.Secret, parsedSecret *models.ParsedSecret) (*validators_models.SecretValidationResult, error) {
	var result *validators_models.SecretValidationResult
	var err error
	asked := false
	for _, secret := range secrets {
		if secret == nil {
			continue
		}
		asked = true
		result, err = v.inner.Validate([]*storage_models.Secret{secret}, parsedSecret)
		if err == nil && result != nil && result.Success {
			return result, nil
		}
	}
	if !asked {
		return v.inner.Validate([]*storage_models.Secret{}, parsedSecret)
	}
	return result, err
}
