// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

import (
	"time"

	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
)

// KeyManagementOptions configures automatic signing key management. It is off by
// default; when enabled the manager maintains signing and validation material.
// Duration zero values receive conservative defaults inside the manager. The
// injected seams (protector, clock, entropy) fall back to safe defaults when
// left nil. The key record store is injected through the ServerConfig store
// seam, not through this options type. Business packages do not read the
// environment; a host loads configuration and injects it here.
//
// ServerConfig.Freeze reads and checks these options; what a host changes
// afterwards has no effect. Automatic keys replace the signing credential
// stores of the host, so Freeze fails when both are configured. It looks for
// signing credentials only once: those a provider function returns later are
// neither used for signing nor reported.
type KeyManagementOptions struct {
	// Enabled turns on automatic key management.
	Enabled bool
	// AutoCreate distinguishes host-unset (nil, defaults to on when enabled) from
	// an explicit host decision. An explicit false means no key is created when
	// the store holds none that can sign, so signing fails instead. It does not
	// turn rotation off: the successor of a key that can sign is still created.
	AutoCreate *bool
	// RotationInterval is the signing lifetime of an active key.
	RotationInterval time.Duration
	// ActivationLeadTime is how long a new key is at least published before it
	// signs, unless no other key can sign.
	// Zero means 24 hours, or a quarter of RotationInterval when that is
	// shorter. At least CacheTTL plus ClockSkew is applied. It also bounds how
	// long signing and the key set go on while the key store cannot be read:
	// this lead time less ClockSkew, at most 24 hours.
	ActivationLeadTime time.Duration
	// RetentionDuration is how long a retired-from-signing key stays published so
	// already-issued tokens remain verifiable. Covering the maximum token
	// lifetime plus clock skew is a host responsibility.
	RetentionDuration time.Duration
	// AllowedAlgorithms is the explicit set of JWA algorithms permitted for
	// signing selection and creation.
	AllowedAlgorithms []string
	// DefaultAlgorithm is the algorithm used to create new keys; it must be a
	// member of AllowedAlgorithms.
	DefaultAlgorithm string
	// CacheTTL bounds how long a key set snapshot is reused.
	CacheTTL time.Duration
	// ClockSkew is the largest supported difference between the clocks of any
	// two instances. Within it every rotated key is published by all instances
	// before one of them signs with it.
	ClockSkew time.Duration
	// AllowMultipleActive offers every active key for signing that was published
	// long enough, instead of only the preferred one. It does not affect how many
	// keys are active: surplus ones stay active until they expire.
	AllowMultipleActive bool
	// Protector protects private key material; nil uses the data protection of
	// the container, see ServerConfig.EnableDataProtection. With an injected key
	// store Freeze fails when the provider in use only encodes. It also fails
	// when the container protects with a random key, but it does not recognize
	// that key behind a wrapper: a host that sets a wrapper around the container
	// data protection here must call ServerConfig.SetDataProtectionKey itself.
	Protector dp.DataProtectionProvider
	// AllowUnencryptedKeys lets Freeze accept an injected key store together
	// with a data protection provider that only encodes. Anyone who can read the
	// store can then read the private keys and forge tokens. Freeze logs a
	// warning while it applies. The high security profile ignores it.
	AllowUnencryptedKeys bool
	// Clock is the injected time source; nil uses the default clock.
	Clock keymgmt.Clock
	// Entropy is the injected random source; nil uses crypto/rand.
	Entropy keymgmt.Entropy
}

func NewKeyManagementOptions() *KeyManagementOptions {
	return &KeyManagementOptions{
		Enabled:           false,
		AllowedAlgorithms: []string{keymgmt.AlgRS256},
		DefaultAlgorithm:  keymgmt.AlgRS256,
	}
}
