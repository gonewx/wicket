// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"github.com/gonewx/godi"

	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// redirectUriValidatorFromProvider yields the redirect URI validator: exact
// comparison, except for the port of a loopback address.
func redirectUriValidatorFromProvider(godi.Provider) validators.RedirectUriValidator {
	return validators_impl.NewLoopbackRedirectUriValidator(validators_impl.NewStrictRedirectUriValidator())
}
