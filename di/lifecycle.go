// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package di owns the composition root: the container that wires the
// store seams a host injects through ServerConfig, the lazy wrappers that
// defer seam reads until first use, and the generated root container.
//
// # Lifecycle contract
//
// Every lazy store wrapper implements io.Closer. Close releases a host
// adapter that was already materialized through the wrapper: when the
// adapter itself implements io.Closer, Close forwards the call and returns
// its error; otherwise Close is a no-op returning nil. A wrapper whose
// seam was never materialized returns nil without constructing anything —
// closing is not a use, so it must not read the seam and must not trigger
// the in-memory fallback warning.
//
// The generated root container tracks the wrappers in construction order
// and releases them through Root.Close in LIFO (reverse-construction)
// order. Root.Close is idempotent: the second call returns the cached
// result of the first, and every resolve after Close panics with
// godi.ErrProviderClosed.
//
// Close waits for the CIBA decisions and ping notifications that have already
// started, for at most five seconds, and then cancels what is left. It does so
// before it releases any of the wrapped store adapters, so a decision in
// progress can still be written, also when the stores of the host share a
// connection pool that one of them closes. A decision that starts later is refused with
// services.ErrBackchannelAuthenticationDecisionServiceClosed and leaves the
// request pending. The five seconds bound this one item only: singletons are
// released one after the other, automatic key management may wait for its own
// work, and host adapters take the time they take, so the duration of
// Root.Close is the sum of them all. A second call made while the first is
// still running does not wait and returns nil; do not exit the process before
// the first call has returned.
//
// A profile service, resource owner validator, CIBA user validator or
// authorization parameters store of the host is closed neither at the end of a
// request nor by Root.Close: the host closes it after Root.Close has returned.
// An authentication handler of the host is made for one request and is closed
// when that request was served.
//
// The host owns the close sequence: it stops its HTTP server first, and it must
// stop using the container and its resolved adapters before calling Root.Close.
// Apart from the CIBA decision service, using an adapter while the container is
// closing is a host error and is not synchronized.
package di

import (
	"io"
	"log/slog"

	"github.com/gonewx/wicket/internal/handlekey"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
)

// The constructors below follow the generator's discovery convention for
// Form A registrations: godi-gen looks up "New" + the exact implementation
// type name (godi-gen main.go:359), so a wrapper type named lazyXxx needs
// NewlazyXxx — the type names themselves are fixed by the lazy-seam design
// in inmemory.go, and the exported constructor is the only seam surface.
//
// NewlazyPersistedGrantStore returns the lazy wrapper the generated root
// assembles for the persisted grant store seam. The wrapper reads the
// ServerConfig seam on first use and falls back to the in-memory store
// with a warning when the host did not inject one.
func NewlazyPersistedGrantStore(cfg *ServerConfig, logger *slog.Logger) *lazyPersistedGrantStore {
	return &lazyPersistedGrantStore{cfg: cfg, logger: logger}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyPersistedGrantStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyDeviceFlowStore returns the lazy wrapper for the device flow
// store seam, behind the decorator that turns handles into storage keys, as do
// the constructors for the other three stores of handles. The clock limits how
// often records stored under their handle are reported.
func NewlazyDeviceFlowStore(cfg *ServerConfig, logger *slog.Logger, clock services.SystemClock) storage.DeviceFlowStore {
	return handlekey.NewDeviceFlowStore(&lazyDeviceFlowStore{cfg: cfg, logger: logger}, cfg.handleKeys(logger, clock))
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyDeviceFlowStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyBackchannelAuthenticationRequestStore returns the lazy wrapper
// for the backchannel authentication request store seam.
func NewlazyBackchannelAuthenticationRequestStore(cfg *ServerConfig, logger *slog.Logger) *lazyBackchannelAuthenticationRequestStore {
	return &lazyBackchannelAuthenticationRequestStore{cfg: cfg, logger: logger}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyBackchannelAuthenticationRequestStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyAuthorizationCodeStore returns the lazy wrapper for the
// authorization code store seam.
func NewlazyAuthorizationCodeStore(cfg *ServerConfig, logger *slog.Logger, clock services.SystemClock) storage.AuthorizationCodeStore {
	return handlekey.NewAuthorizationCodeStore(&lazyAuthorizationCodeStore{cfg: cfg, logger: logger}, cfg.handleKeys(logger, clock))
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyAuthorizationCodeStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyRefreshTokenStore returns the lazy wrapper for the refresh token
// store seam.
func NewlazyRefreshTokenStore(cfg *ServerConfig, logger *slog.Logger, clock services.SystemClock) storage.RefreshTokenStore {
	return handlekey.NewRefreshTokenStore(&lazyRefreshTokenStore{cfg: cfg, logger: logger}, cfg.handleKeys(logger, clock))
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyRefreshTokenStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyReferenceTokenStore returns the lazy wrapper for the reference
// token store seam.
func NewlazyReferenceTokenStore(cfg *ServerConfig, logger *slog.Logger, clock services.SystemClock) storage.ReferenceTokenStore {
	return handlekey.NewReferenceTokenStore(&lazyReferenceTokenStore{cfg: cfg, logger: logger}, cfg.handleKeys(logger, clock))
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyReferenceTokenStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyUserConsentStore returns the lazy wrapper for the user consent
// store seam.
func NewlazyUserConsentStore(cfg *ServerConfig, logger *slog.Logger) *lazyUserConsentStore {
	return &lazyUserConsentStore{cfg: cfg, logger: logger}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyUserConsentStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazySessionStore returns the lazy wrapper for the session store
// seam. The clock feeds the in-memory fallback store.
func NewlazySessionStore(cfg *ServerConfig, logger *slog.Logger, clock services.SystemClock) *lazySessionStore {
	return &lazySessionStore{cfg: cfg, logger: logger, clock: clock}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazySessionStore) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyDistributedCache returns the lazy wrapper for the distributed
// cache seam.
func NewlazyDistributedCache(cfg *ServerConfig, logger *slog.Logger) *lazyDistributedCache {
	return &lazyDistributedCache{cfg: cfg, logger: logger}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyDistributedCache) Close() error {
	return closeMaterialized(s.impl)
}

// NewLazyRecordStore returns the lazy wrapper for the key record store
// seam.
func NewlazyRecordStore(cfg *ServerConfig, logger *slog.Logger) *lazyRecordStore {
	return &lazyRecordStore{cfg: cfg, logger: logger}
}

// Close releases a materialized host adapter, if any. See the package
// lifecycle contract.
func (s *lazyRecordStore) Close() error {
	return closeMaterialized(s.impl)
}

// closeMaterialized forwards Close to an adapter that implements
// io.Closer. A nil adapter (unmaterialized seam) or an adapter without a
// Close method releases nothing and returns nil.
func closeMaterialized(adapter any) error {
	if closer, ok := adapter.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

var _ io.Closer = (*lazyPersistedGrantStore)(nil)
var _ io.Closer = (*lazyDeviceFlowStore)(nil)
var _ io.Closer = (*lazyBackchannelAuthenticationRequestStore)(nil)
var _ io.Closer = (*lazyAuthorizationCodeStore)(nil)
var _ io.Closer = (*lazyRefreshTokenStore)(nil)
var _ io.Closer = (*lazyReferenceTokenStore)(nil)
var _ io.Closer = (*lazyUserConsentStore)(nil)
var _ io.Closer = (*lazySessionStore)(nil)
var _ io.Closer = (*lazyDistributedCache)(nil)
var _ io.Closer = (*lazyRecordStore)(nil)
