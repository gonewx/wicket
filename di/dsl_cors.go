// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/hosting"
)

// registerCrossOriginAccess hands the cross-origin access Freeze has built to
// the endpoint middleware. It is nil while EnableCors was not called.
func registerCrossOriginAccess() {
	var r godi.Registry

	godi.AddTransientFactory[*hosting.CrossOriginAccess](&r, func(p godi.Provider) *hosting.CrossOriginAccess {
		return godi.GetRequired[*ServerConfig](p).crossOriginAccess
	})
}
