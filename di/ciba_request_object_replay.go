// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

// cibaRequestObjectFeatureName names the jti replay check of CIBA request
// objects among the features that depend on the replay registry.
const cibaRequestObjectFeatureName = "ciba_request_object"

// enableCIBARequestObjectReplay records the CIBA request object replay check
// as a replay dependent feature; Freeze calls it before the replay registry
// seam is checked. The check exists only while request objects require an
// asymmetric signature, because only then is the CIBA request object
// decorator assembled. Under the high security profile it is always
// recorded, so a profile without a registry source fails the seam check.
// Otherwise it is recorded only when a registry source can be resolved (an
// injected registry or the declared in-memory fallback), and the decorator
// runs without the check when none can.
func (c *ServerConfig) enableCIBARequestObjectReplay() {
	if !c.AsymmetricRequestObjectsRequired() {
		return
	}
	if c.HighSecurityProfileEnabled() || c.replayRegistryProvider != nil || c.allowInMemoryReplayRegistryFallback {
		c.enableReplayDependentFeature(cibaRequestObjectFeatureName)
	}
}
