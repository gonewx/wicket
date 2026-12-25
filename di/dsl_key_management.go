// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// godi-gen DSL input — DO NOT DELETE.
// godi-gen scans this file's godi.Add* calls at code-generation time to produce
// container_gen.go. These functions are never called at runtime; they exist solely
// as declarative registration markers for the generator.

package di

import (
	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/keymgmt"
)

// registerKeyManagement wires the automatic key manager. It is registered as a
// singleton so its in-memory key state and cache persist across the transient
// consumers that resolve it. The key record store comes from the ServerConfig
// seam through a lazy wrapper, so eager singleton assembly does not freeze the
// host seam prematurely; a host that injects a store adapter via the seam gets
// it, anything else falls back to the in-memory record store with a warning.
func registerKeyManagement() {
	var r godi.Registry

	godi.AddSingleton[keymgmt.RecordStore, lazyRecordStore](&r)

	// The options are not final yet: Freeze completes the manager, see
	// key_management.go. It is built after the record store and therefore
	// closed before it.
	godi.AddSingletonFactory[*keymgmt.Manager](&r, newContainerKeyManager)
}
