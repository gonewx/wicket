// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/validators"
)

// registerTokenValidator replaces the registration of the token validator. The
// generator reads the files by name and the last registration counts, so the name
// of this one has to sort after dsl_pluggable_services.go.
func registerTokenValidator() {
	var r godi.Registry

	godi.AddTransientFactory[validators.TokenValidator](&r, tokenValidatorFromProvider)
}
