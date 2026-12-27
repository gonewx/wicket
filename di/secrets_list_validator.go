// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/validators"
)

// The generator makes the accessors of a type registered more than once
// unexported. These two were exported before registerSecretValidation added a
// second registration of the secrets list validator, and stay so.

// NewSecretsListValidator returns the secrets list validator the endpoints
// use, as godi.GetRequired does.
func (r *Root) NewSecretsListValidator() validators.SecretsListValidator {
	return godi.GetRequired[validators.SecretsListValidator](r)
}

// NewSecretsListValidator returns the secrets list validator the endpoints
// use, as godi.GetRequired does.
func (s *RootScope) NewSecretsListValidator() validators.SecretsListValidator {
	return godi.GetRequired[validators.SecretsListValidator](s)
}
