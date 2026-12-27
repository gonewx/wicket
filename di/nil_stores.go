// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"slices"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/storage"
)

// A provider is not called before the store is first used, so a nil that a
// setter was given would only show there, as a panic of the request. Freeze
// refuses it instead, but only where the setting is used and nil has no meaning
// of its own. The elements of SetSigningCredentialStores are checked with the
// credentials, see signing_keys.go.

// setHostValue records the value the named setter was called with. Its provider
// form takes the record back with forgetHostValue: Freeze does not call
// providers.
func (c *ServerConfig) setHostValue(setter string, value any) {
	if c.hostValues == nil {
		c.hostValues = map[string]any{}
	}
	c.hostValues[setter] = value
}

func (c *ServerConfig) forgetHostValue(setter string) {
	delete(c.hostValues, setter)
}

// requireNoNilStores panics with every setter that was given a nil on which a
// request would panic.
func (c *ServerConfig) requireNoNilStores(keyManagement keymgmt.Config) {
	var refused []string
	// nilMeansUnset says that a plain nil is as good as no call. A nil pointer
	// in an interface never is: the store is then used instead of a fallback.
	check := func(setter string, value any, used, nilMeansUnset bool) {
		if used && holdsNil(value) && !(value == nil && nilMeansUnset) {
			refused = append(refused, setter)
		}
	}
	checkSet := func(setter string, used, nilMeansUnset bool) {
		if value, set := c.hostValues[setter]; set {
			check(setter, value, used, nilMeansUnset)
		}
	}
	fallback := c.allowInMemoryFallback
	checkSet("SetAuthorizationParametersMessageStore", true, true)
	// The grant stores and the cache count as used even if their endpoints are
	// off: clients and their grant types change at run time, and revoking the
	// grants of a user goes through all of them.
	checkSet("SetPersistedGrantStore", true, fallback)
	checkSet("SetDeviceFlowStore", true, fallback)
	checkSet("SetBackchannelAuthenticationRequestStore", true, fallback)
	checkSet("SetAuthorizationCodeStore", true, fallback)
	checkSet("SetRefreshTokenStore", true, fallback)
	checkSet("SetReferenceTokenStore", true, fallback)
	checkSet("SetUserConsentStore", true, fallback)
	checkSet("SetSessionStore", c.usesSessionStore(), fallback)
	checkSet("SetDistributedCache", true, fallback)
	checkSet("SetRecordStore", keyManagement.Enabled, fallback)
	check("SetClientStore", c.clientStore, true, true)
	check("SetClientRegistrationStore", c.clientRegistrationStore, true, true)
	checkSet("SetPushedAuthorizationRequestStore", c.pushedAuthorizationRequired(), false)
	// Without a provider the check of the feature reports it.
	check("SetPushedAuthorizationDataProtectionProvider", c.pushedAuthorizationDataProtectionProvider, c.pushedAuthorizationRequired(), true)
	check("SetSessionCookieDataProtectionProvider", c.sessionCookieDataProtectionProvider, c.RevokeGrantsOnSessionSubjectChange(), true)
	checkSet("SetReplayRegistry", len(c.replayDependentFeatures) > 0, c.allowInMemoryReplayRegistryFallback)
	validationKeys, _ := c.hostValues["SetValidationKeysStores"].([]storage.ValidationKeysStore)
	if slices.ContainsFunc(validationKeys, func(store storage.ValidationKeysStore) bool { return holdsNil(store) }) {
		refused = append(refused, "SetValidationKeysStores")
	}
	if len(refused) > 0 {
		panic("the host set nil with: " + strings.Join(refused, ", ") + "; pass a value, or leave the call out")
	}
}

// usesSessionStore reports whether a request may reach the session store: the
// server keeps sessions, or a logout revokes the refresh tokens of one. Without
// options to look at it is taken for used.
func (c *ServerConfig) usesSessionStore() bool {
	bound := c.boundWicketOptions()
	return len(bound) == 0 || c.RevokeOnlineRefreshTokensOnLogout() ||
		slices.ContainsFunc(bound, func(options *config_options.WicketOptions) bool {
			return options.ServerSideSessions != nil && options.ServerSideSessions.Enabled
		})
}
