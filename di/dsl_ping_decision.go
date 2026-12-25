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
	services_impl "github.com/gonewx/wicket/services/impl"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
)

// registerBackchannelAuthenticationDecision wires the decision service of CIBA
// requests. The service is transient, because the singletons are built before
// the host injects its notification client, and is no io.Closer, because the
// container would otherwise keep every resolved one. Only the registry of the
// work in flight is a singleton, which Root.Close waits for.
//
// The generator builds singletons in the order of the file names, and those a
// factory asks for before it. This file sorts after dsl_inmemory.go and before
// dsl_pluggable_services.go, and the factory asks for the stores in the order
// those files register them, so the stores are released in the same order as
// without it.
func registerBackchannelAuthenticationDecision() {
	var r godi.Registry

	godi.AddSingletonFactory[*services_impl.BackchannelAuthenticationDeliveries](&r, func(p godi.Provider) *services_impl.BackchannelAuthenticationDeliveries {
		// Not unused dependencies: singletons are released in the reverse
		// order of their construction, so building the stores first keeps
		// them open while Close waits for the decisions being written. The
		// request store alone would not do: stores of a host may share a
		// connection pool that the first one to be closed closes. The key
		// record store and the stores of dsl_inmemory.go are built already.
		// All of them are lazy wrappers; no store of the host is read here.
		_ = godi.GetRequired[storage.BackchannelAuthenticationRequestStore](p)
		_ = godi.GetRequired[services.DistributedCache](p)
		_ = godi.GetRequired[storage.AuthorizationCodeStore](p)
		_ = godi.GetRequired[storage.RefreshTokenStore](p)
		_ = godi.GetRequired[storage.ReferenceTokenStore](p)
		_ = godi.GetRequired[storage.UserConsentStore](p)
		_ = godi.GetRequired[sessionpkg.Store](p)
		return services_impl.NewBackchannelAuthenticationDeliveries(godi.GetRequired[*slog.Logger](p))
	})
	godi.AddTransient[services.BackchannelAuthenticationDecisionService, services_impl.BackchannelAuthenticationDecisionService](&r)
}
