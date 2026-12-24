// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

// ConfigurationFrozen reports whether ServerConfig.Freeze has run. The server
// refuses to serve a root while it has not.
func (r *Root) ConfigurationFrozen() bool {
	return r.ServerConfig().Frozen()
}
