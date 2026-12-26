// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package loginhandlers connects the handlers of the external logins a host
// has added by name with the handler provider.
package loginhandlers

import (
	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
)

// LoginHandlerSource makes the handlers of schemes that have no handler
// registered in the container.
type LoginHandlerSource interface {
	// NewHandler returns a new handler each time, and nil for a scheme it does
	// not know.
	NewHandler(provider godi.Provider, scheme string) auth.Handler
}
