// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"log/slog"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// registerSecretValidation replaces the registration of the secrets list
// validator with one that judges every stored secret on its own. Being
// registered later, it takes precedence.
func registerSecretValidation() {
	var r godi.Registry

	godi.AddTransientFactory[validators.SecretsListValidator](&r, func(p godi.Provider) validators.SecretsListValidator {
		return validators_impl.NewSeparateSecretsValidator(validators_impl.NewSecretValidator(
			godi.GetRequired[services.SystemClock](p),
			godi.GetServices[validators.SecretValidator](p),
			godi.GetRequired[*slog.Logger](p),
		))
	})
}
