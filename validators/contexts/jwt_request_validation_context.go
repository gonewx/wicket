// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package validators_contexts

import storage_models "github.com/gonewx/wicket/storage/models"

type JwtRequestValidationContext struct {
	Client              *storage_models.Client
	JwtTokenString      string
	StrictJarValidation *bool
	IncludeJti          bool
	// SkipLifetimeValidation skips the exp, nbf and iat checks of the
	// request object while every other check still applies. It is set only
	// for a request object pushed through PAR and presented again on a
	// validated interaction round trip, whose lifetime was checked at push
	// time and is bounded by the pushed request's own deadlines. The zero
	// value validates the lifetime.
	SkipLifetimeValidation bool
}
