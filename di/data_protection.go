// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"crypto/rand"
	"fmt"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/dp"
	services_impl "github.com/gonewx/wicket/services/impl"
)

// Data protection of the container's dp.DataProtectionProvider binding.
//
// By default the binding only encodes (services/impl.DataProtectionProvider):
// whatever it protects, such as message handles, can be read and forged.
// Once data protection is enabled with EnableDataProtection, or forced by
// the high security profile, the binding protects with
// services/impl.AEADDataProtectionProvider from Freeze on. The binding is
// constructed while NewRoot builds the container, before the host declares
// anything, so it reads the effective provider on every Protect and
// Unprotect call instead of fixing it at construction: before Freeze, and
// whenever data protection is not enabled, it encodes as before.

// dataProtectionRandomKeyWarning is logged by Freeze when data protection is
// enabled without a host key.
const dataProtectionRandomKeyWarning = "data protection enabled without a host key: Freeze generated a random key held only by this process. " +
	"Instances that serve the same clients must share one key (call SetDataProtectionKey), " +
	"and after a restart nothing protected before it can be unprotected any more: message handles, pushed authorization payloads, " +
	"session cookies, external login state (in-flight external sign-ins fail) and keymgmt private key records protected with this provider"

// dataProtectionOffWarning is logged by Freeze while data protection is not
// enabled.
const dataProtectionOffWarning = "data protection is off: message handles can be read and forged, and the logout page always asks the user to confirm. " +
	"Call EnableDataProtection and SetDataProtectionKey"

// EnableDataProtection declares that the container's dp.DataProtectionProvider
// binding protects with an authenticated cipher (AES-256-GCM under keys
// derived per purpose chain) instead of encoding only. The key is the one of
// SetDataProtectionKey; without one, Freeze generates a random key and logs
// a warning. It must be called before Freeze. A repeated call has no further
// effect. The high security profile enables data protection as well.
func (c *ServerConfig) EnableDataProtection() {
	c.mustBeMutable("EnableDataProtection")
	c.dataProtectionDeclared = true
}

// SetDataProtectionKey sets the key of the data protection that
// EnableDataProtection or the high security profile enables. The key must
// be at least services/impl.DataProtectionKeyMinLength bytes long; it is
// copied. Every instance that serves the same clients must use the same key.
// Freeze fails for a key while data protection is not enabled. It must be
// called before Freeze.
func (c *ServerConfig) SetDataProtectionKey(key []byte) {
	c.mustBeMutable("SetDataProtectionKey")
	if len(key) < services_impl.DataProtectionKeyMinLength {
		panic(fmt.Sprintf("SetDataProtectionKey: the key must be at least %d bytes, got %d", services_impl.DataProtectionKeyMinLength, len(key)))
	}
	c.dataProtectionKey = append([]byte(nil), key...)
}

// DataProtectionEnabled reports whether data protection is enabled: declared
// with EnableDataProtection or forced by the high security profile.
func (c *ServerConfig) DataProtectionEnabled() bool {
	return c != nil && (c.dataProtectionDeclared || c.HighSecurityProfileEnabled())
}

// activeDataProtectionProvider returns the provider Freeze resolved, or nil
// before Freeze and while data protection is not enabled.
func (c *ServerConfig) activeDataProtectionProvider() *services_impl.AEADDataProtectionProvider {
	if c == nil {
		return nil
	}
	return c.dataProtectionActive.Load()
}

// warnDataProtection logs message to the logger set by SetLogger, or to
// defaultLogger when none is set, the same as the store seam warnings.
func (c *ServerConfig) warnDataProtection(message string) {
	logger := c.Logger()
	if logger == nil {
		logger = defaultLogger()
	}
	logger.Warn(message)
}

// resolveDataProtection is the data protection step of Freeze: it warns while
// data protection is not enabled and rejects a key then, generates a random
// key with a warning when none was set, and publishes the provider. A provider
// already published is kept, so the key never changes after the first Freeze.
func (c *ServerConfig) resolveDataProtection() {
	if !c.DataProtectionEnabled() {
		if c.dataProtectionKey != nil {
			panic("SetDataProtectionKey was called but data protection is not enabled; call EnableDataProtection or EnableHighSecurityProfile")
		}
		c.warnDataProtection(dataProtectionOffWarning)
		return
	}
	if c.dataProtectionActive.Load() != nil {
		return
	}
	key := c.dataProtectionKey
	if key == nil {
		key = make([]byte, services_impl.DataProtectionKeyMinLength)
		if _, err := rand.Read(key); err != nil {
			panic(fmt.Sprintf("data protection: generate random key: %v", err))
		}
		c.warnDataProtection(dataProtectionRandomKeyWarning)
	}
	provider, err := services_impl.NewAEADDataProtectionProvider(key)
	if err != nil {
		panic(err.Error())
	}
	c.dataProtectionActive.Store(provider)
}

// newContainerDataProtectionProvider builds the container's
// dp.DataProtectionProvider binding.
func newContainerDataProtectionProvider(p godi.Provider) dp.DataProtectionProvider {
	return &containerDataProtectionProvider{config: godi.GetRequired[*ServerConfig](p)}
}

// containerDataProtectionProvider is the late-bound container binding. Its
// protectors record their purpose chain and resolve the effective provider
// of config on every call.
type containerDataProtectionProvider struct {
	config *ServerConfig
}

func (p *containerDataProtectionProvider) Create(purpose string) dp.DataProtector {
	return containerDataProtector{config: p.config, purposes: []string{purpose}}
}

// protects reports whether the provider currently protects rather than only
// encodes. A nil pointer does not.
func (p *containerDataProtectionProvider) protects() bool {
	return p != nil && p.config.DataProtectionEnabled() && p.config.activeDataProtectionProvider() != nil
}

type containerDataProtector struct {
	config   *ServerConfig
	purposes []string
}

func (p containerDataProtector) Create(purpose string) dp.DataProtector {
	purposes := make([]string, 0, len(p.purposes)+1)
	purposes = append(purposes, p.purposes...)
	purposes = append(purposes, purpose)
	return containerDataProtector{config: p.config, purposes: purposes}
}

func (p containerDataProtector) Protect(data []byte) []byte {
	return p.resolve().Protect(data)
}

func (p containerDataProtector) Unprotect(data []byte) ([]byte, error) {
	return p.resolve().Unprotect(data)
}

// resolve returns the protector of the purpose chain under the provider in
// effect now: the AEAD provider Freeze published, otherwise the default
// encoding provider.
func (p containerDataProtector) resolve() dp.DataProtector {
	var base dp.DataProtectionProvider = services_impl.NewDataProtectionProvider()
	if active := p.config.activeDataProtectionProvider(); active != nil {
		base = active
	}
	protector := base.Create(p.purposes[0])
	for _, purpose := range p.purposes[1:] {
		protector = protector.Create(purpose)
	}
	return protector
}
