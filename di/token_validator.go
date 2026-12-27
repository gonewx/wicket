// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// tokenValidatorFromProvider builds the token validator of every endpoint. It is
// the one place that adds something to the validator of the core: a second
// registration would drop what this one adds.
func tokenValidatorFromProvider(p godi.Provider) validators.TokenValidator {
	var validator validators.TokenValidator = validators_impl.NewTokenValidator(
		godi.GetRequired[*slog.Logger](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[services.IssuerNameService](p),
		godi.GetRequired[storage.ReferenceTokenStore](p),
		godi.GetRequired[validators.CustomTokenValidator](p),
		godi.GetRequired[storage.ClientStore](p),
		godi.GetRequired[services.ProfileService](p),
		godi.GetRequired[services.KeyMaterialService](p),
		godi.GetRequired[services.SessionCoordinationService](p),
		godi.GetRequired[services.SystemClock](p),
	)
	// Outermost, so that every layer below can report validators.ErrUnavailable.
	return unavailableTokenValidator{validator}
}

// The generator makes the accessors of a type registered more than once
// unexported, see secrets_list_validator.go. These two were exported before
// registerTokenValidator added a second registration, and stay so.

// NewTokenValidator returns the token validator the endpoints use, as
// godi.GetRequired does.
func (r *Root) NewTokenValidator() validators.TokenValidator {
	return godi.GetRequired[validators.TokenValidator](r)
}

// NewTokenValidator returns the token validator the endpoints use, as
// godi.GetRequired does.
func (s *RootScope) NewTokenValidator() validators.TokenValidator {
	return godi.GetRequired[validators.TokenValidator](s)
}
