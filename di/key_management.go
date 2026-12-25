// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
)

// Automatic signing key management.
//
// The container builds its key manager in NewRoot, before the host can change
// WicketOptions.KeyManagement. The manager is therefore deferred: Freeze reads
// the options once, checks them, and as its last step publishes a copy that the
// manager runs on. The checks of the high security profile and the startup
// warnings read the same copy, so they judge what the server signs with.

// minStaleSnapshotPeriod is the shortest time the server should go on signing
// while the key store cannot be read; Freeze warns below it.
const minStaleSnapshotPeriod = time.Hour

// keyManagementSeams is what the container gives its key manager besides the
// options. options is the value the host changes; KeyManagement is read from it
// in Freeze, so a host may also replace that field as a whole.
type keyManagementSeams struct {
	options    *config_options.WicketOptions
	store      keymgmt.RecordStore
	protection dp.DataProtectionProvider
	clock      keymgmt.Clock
	logger     *slog.Logger
}

// resolvedKeyManagement is the outcome of the key management step of Freeze.
type resolvedKeyManagement struct {
	// assembly is nil for a ServerConfig without a container.
	assembly *keymgmt.Assembly
	config   keymgmt.Config
	warnings []string
}

// newContainerKeyManager builds the key manager of the container and registers
// with the ServerConfig what Freeze needs to complete it.
func newContainerKeyManager(p godi.Provider) *keymgmt.Manager {
	config := godi.GetRequired[*ServerConfig](p)
	config.keyManagementSeams = &keyManagementSeams{
		options:    godi.GetRequired[*config_options.WicketOptions](p),
		store:      godi.GetRequired[keymgmt.RecordStore](p),
		protection: godi.GetRequired[dp.DataProtectionProvider](p),
		clock:      godi.GetRequired[services.SystemClock](p),
		logger:     godi.GetRequired[*slog.Logger](p),
	}
	return keymgmt.NewDeferredManager(func() *keymgmt.Assembly {
		if resolved := config.keyManagementActive.Load(); resolved != nil {
			return resolved.assembly
		}
		return nil
	})
}

// KeyManagementEnabled reports whether the server signs with automatically
// managed keys. It is false until Freeze has succeeded.
func (c *ServerConfig) KeyManagementEnabled() bool {
	if c == nil {
		return false
	}
	resolved := c.keyManagementActive.Load()
	return resolved != nil && resolved.config.Enabled
}

// resolveKeyManagement is the key management step of Freeze: it reads and
// copies the options and panics with everything that keeps enabled key
// management from working. It neither publishes the result, see
// publishKeyManagement, nor accesses the key store. Once a result is published,
// a repeated Freeze goes on with it.
func (c *ServerConfig) resolveKeyManagement() *resolvedKeyManagement {
	if published := c.keyManagementActive.Load(); published != nil {
		return published
	}
	resolved := &resolvedKeyManagement{}
	seams := c.keyManagementSeams
	if seams == nil {
		return resolved
	}
	var options config_options.KeyManagementOptions
	if seams.options != nil && seams.options.KeyManagement != nil {
		options = *seams.options.KeyManagement
	}
	// TokenLifetimeCeiling stays unset: token lifetimes are per-client runtime
	// data, so no ceiling is visible here. A host constructing the manager
	// directly may supply one to arm the retention adequacy warning.
	resolved.config = keymgmt.Config{
		Enabled:             options.Enabled,
		AutoCreate:          resolveAutoCreate(&options),
		RotationInterval:    options.RotationInterval,
		ActivationLeadTime:  options.ActivationLeadTime,
		RetentionDuration:   options.RetentionDuration,
		AllowedAlgorithms:   slices.Clone(options.AllowedAlgorithms),
		DefaultAlgorithm:    options.DefaultAlgorithm,
		CacheTTL:            options.CacheTTL,
		ClockSkew:           options.ClockSkew,
		AllowMultipleActive: options.AllowMultipleActive,
	}.WithDefaults()
	resolved.assembly = &keymgmt.Assembly{
		Config:     resolved.config,
		Store:      seams.store,
		Protection: options.Protector,
		Clock:      options.Clock,
		Entropy:    options.Entropy,
		Logger:     seams.logger,
	}
	if resolved.assembly.Protection == nil {
		resolved.assembly.Protection = seams.protection
	}
	if resolved.assembly.Clock == nil {
		resolved.assembly.Clock = seams.clock
	}
	if resolved.assembly.Entropy == nil {
		resolved.assembly.Entropy = rand.Reader
	}
	if !resolved.config.Enabled {
		return resolved
	}

	var problems []string
	if err := resolved.config.Validate(); err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), keymgmt.ErrConfiguration.Error()+": "))
	}
	problem, warning := c.checkKeyProtection(resolved.assembly.Protection, options.AllowUnencryptedKeys)
	if problem != "" {
		problems = append(problems, problem)
	}
	if warning != "" {
		resolved.warnings = append(resolved.warnings, warning)
	}
	// Only what the provider function returns now is seen. Credentials it returns
	// later are neither used for signing nor reported.
	if slices.ContainsFunc(c.SigningCredentialStores(), func(store storage.SigningCredentialStore) bool { return store != nil }) {
		problems = append(problems, "signing credential stores are configured as well; remove them to sign with automatically managed keys, or set KeyManagement.Enabled to false")
	}
	if len(problems) > 0 {
		panic("key management cannot be served: " + strings.Join(problems, "; "))
	}
	return resolved
}

// checkKeyProtection judges how the private keys of enabled key management are
// kept, from the protection provider in use and whether the host injected a key
// store. It returns the reason to refuse, or a warning.
func (c *ServerConfig) checkKeyProtection(provider dp.DataProtectionProvider, allowUnencrypted bool) (problem, warning string) {
	injected := c.recordStoreProvider != nil
	err := keymgmt.CheckProtection(provider)
	reversible := errors.Is(err, keymgmt.ErrProtectionReversible)
	switch {
	case err != nil && !reversible:
		return "the data protection provider does not return the data it protected, so no private key could be recovered; correct KeyManagement.Protector", ""
	case !injected:
		return "", "automatically managed signing keys are kept in memory only: after a restart no token issued before can be verified, and several instances sign with different keys; call SetRecordStore with a key store shared by every instance"
	case reversible && c.HighSecurityProfileEnabled():
		return "the data protection provider only encodes, so anyone who reads the injected key store could read the private keys; set KeyManagement.Protector to a provider that encrypts, or leave it unset (AllowUnencryptedKeys does not apply in the high security profile)", ""
	case reversible && !allowUnencrypted:
		return "the data protection provider only encodes, so anyone who reads the injected key store could read the private keys; call EnableDataProtection and SetDataProtectionKey or set KeyManagement.Protector to a provider that encrypts, or set KeyManagement.AllowUnencryptedKeys to accept this", ""
	case reversible:
		return "", "KeyManagement.AllowUnencryptedKeys is set and the data protection provider only encodes: anyone who reads the key store can read the private signing keys and forge tokens"
	case protectsWithRandomKey(provider):
		return "the private keys in the injected key store would be protected with a random key that is lost on restart; call SetDataProtectionKey with a key shared by every instance, or do not inject a key store in development", ""
	}
	return "", ""
}

// protectsWithRandomKey reports whether the provider is the binding of a
// container whose data protection runs on a key Freeze generated. A provider of
// the host that wraps the binding is not recognized; that host has to set a
// fixed key itself.
func protectsWithRandomKey(provider dp.DataProtectionProvider) bool {
	container, ok := provider.(*containerDataProtectionProvider)
	return ok && container.protects() && container.config.dataProtectionKey == nil
}

// warnKeyManagement logs what an enabled key management puts up with.
func (c *ServerConfig) warnKeyManagement(resolved *resolvedKeyManagement, logger *slog.Logger) {
	if !resolved.config.Enabled {
		return
	}
	for _, warning := range resolved.warnings {
		logger.Warn(warning)
	}
	config := resolved.config
	// This is the time keymgmt.Manager serves its last snapshot for.
	lead := max(config.ActivationLeadTime, config.CacheTTL+config.ClockSkew)
	if period := lead - config.ClockSkew; period < minStaleSnapshotPeriod {
		logger.Warn("signing and the key set stop soon after the key store becomes unreachable; raise KeyManagement.ActivationLeadTime to bridge a longer failure",
			slog.Duration("period", period))
	}
	const mismatch = "a signing algorithm is required that automatic key management creates no key for; token requests fail unless a key of it exists"
	refuses := func(algorithms []string) bool {
		return len(algorithms) > 0 && !slices.Contains(algorithms, config.DefaultAlgorithm)
	}
	for _, client := range c.Clients() {
		if client != nil && refuses(client.AllowedIdentityTokenSigningAlgorithms) {
			logger.Warn(mismatch, slog.String("clientId", client.ClientId), slog.String("defaultAlgorithm", config.DefaultAlgorithm))
		}
	}
	for _, resource := range c.ApiResources() {
		if resource != nil && refuses(resource.AllowedAccessTokenSigningAlgorithms) {
			logger.Warn(mismatch, slog.String("apiResource", resource.Name), slog.String("defaultAlgorithm", config.DefaultAlgorithm))
		}
	}
}

// publishKeyManagement hands the result to the key manager. It is the last step
// of Freeze, so that a failed Freeze leaves the manager without an assembly.
func (c *ServerConfig) publishKeyManagement(resolved *resolvedKeyManagement) {
	c.keyManagementActive.CompareAndSwap(nil, resolved)
}

// resolveAutoCreate maps the tri-state AutoCreate option: unset defaults to on so
// an enabled manager bootstraps a key; an explicit value is honoured.
func resolveAutoCreate(opts *config_options.KeyManagementOptions) bool {
	if opts.AutoCreate == nil {
		return true
	}
	return *opts.AutoCreate
}
