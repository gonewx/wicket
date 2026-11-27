// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dynamicscheme

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
)

// snapshot is an immutable enabled-provider view: a lookup map plus a
// scheme-ordered slice. Once built it is never mutated, so it can be shared
// across goroutines without further locking.
type snapshot struct {
	byScheme map[string]*Provider
	ordered  []*Provider
}

// Resolver merges the dynamic provider store view behind a per-instance TTL
// cache. When disabled it exposes no dynamic providers and refuses registration,
// preserving the static-only pass-through baseline. The cache holds the
// enabled-provider snapshot with an absolute expiry of load start + cacheTTL,
// read from the injected clock when the load begins, so a slow store load eats
// into the TTL rather than extending it; a read after expiry reloads from the
// store, and Register/Remove invalidate the cache immediately so a runtime
// change is visible without waiting for the TTL. A non-positive cacheTTL disables caching.
//
// The store is never called while r.mu is held: the mutex only guards the cache
// fields, the generation counter and the in-flight load, so a slow store does not
// serialize readers or block Register/Remove. With caching enabled, concurrent
// reads that miss the cache share one in-flight load; Register/Remove bump the
// generation and detach that load, so its result reaches only the reads already
// waiting on it and is never cached, and a read starting after Register/Remove
// returns triggers a fresh load. With caching disabled every read loads on its
// own, in parallel, so a store write completed before the read began is always
// visible.
type Resolver struct {
	store    ProviderStore
	clock    Clock
	enabled  bool
	cacheTTL time.Duration

	mu        sync.Mutex
	cached    *snapshot
	expiresAt time.Time
	// gen is bumped by invalidate; a load commits to the cache only when the
	// generation it started under is still current.
	gen uint64
	// inflight is the load shared by cache-missing reads of the current
	// generation (caching enabled only); nil when none is running.
	inflight *loadCall
}

// loadCall is one in-flight store load shared by the reads that joined it. snap
// and err are written by the initiating goroutine before done is closed and are
// read by waiters only after done is closed.
type loadCall struct {
	done chan struct{}
	gen  uint64
	// start is the clock reading taken when the load was registered; the cache
	// expiry is computed from it, not from when the load returned.
	start time.Time
	snap  *snapshot
	err   error
	// waiters counts the reads that joined this load (guarded by Resolver.mu).
	waiters int
}

// errLoadAborted is what reads waiting on a shared load receive when the store
// panicked during that load; the panic itself propagates in the goroutine that
// ran the load.
var errLoadAborted = errors.New("dynamic provider store load aborted")

// NewResolver builds a resolver over store and clock. When enabled is false the
// resolver behaves as an empty dynamic source. A nil store falls back to an
// in-memory store; a nil clock disables caching (caching needs a time source),
// so the enabled path never dereferences a nil seam. The DI path always injects
// both, so these guards only matter for direct construction.
func NewResolver(store ProviderStore, clock Clock, enabled bool, cacheTTL time.Duration) *Resolver {
	if store == nil {
		store = NewMemoryStore()
	}
	if clock == nil {
		cacheTTL = 0
	}
	return &Resolver{store: store, clock: clock, enabled: enabled, cacheTTL: cacheTTL}
}

// Enabled reports whether the dynamic subsystem is active.
func (r *Resolver) Enabled() bool { return r != nil && r.enabled }

// Get returns the enabled provider for scheme. A disabled resolver, a missing
// scheme, or an individually-disabled provider all return (nil, false, nil).
func (r *Resolver) Get(scheme string) (*Provider, bool, error) {
	if !r.Enabled() {
		return nil, false, nil
	}
	snap, err := r.snapshot()
	if err != nil {
		return nil, false, err
	}
	provider, ok := snap.byScheme[scheme]
	if !ok {
		return nil, false, nil
	}
	return provider.clone(), true, nil
}

// All returns every enabled provider ordered by scheme name. A disabled resolver
// returns (nil, nil).
func (r *Resolver) All() ([]*Provider, error) {
	if !r.Enabled() {
		return nil, nil
	}
	snap, err := r.snapshot()
	if err != nil {
		return nil, err
	}
	out := make([]*Provider, 0, len(snap.ordered))
	for _, provider := range snap.ordered {
		out = append(out, provider.clone())
	}
	return out, nil
}

// Register upserts a provider and invalidates the cache. It errors when the
// resolver is disabled. The store write must precede invalidate: in the reverse
// order a load that read the store before the write could register under the
// new generation and cache the stale result.
func (r *Resolver) Register(provider *Provider) error {
	if !r.Enabled() {
		return fmt.Errorf("dynamic provider subsystem is disabled")
	}
	if err := r.store.PutProvider(provider); err != nil {
		return storeerr.Wrap("put dynamic provider", err)
	}
	r.invalidate()
	return nil
}

// Remove deletes a provider by scheme and invalidates the cache. It errors when
// the resolver is disabled. As in Register, the store write precedes invalidate.
func (r *Resolver) Remove(scheme string) error {
	if !r.Enabled() {
		return fmt.Errorf("dynamic provider subsystem is disabled")
	}
	if err := r.store.DeleteProvider(scheme); err != nil {
		return storeerr.Wrap("delete dynamic provider", err)
	}
	r.invalidate()
	return nil
}

// snapshot returns the current enabled-provider snapshot, reloading from the
// store when the cache is empty, expired, or caching is disabled. The store is
// read and the snapshot built outside r.mu.
func (r *Resolver) snapshot() (*snapshot, error) {
	if r.cacheTTL <= 0 {
		return r.load()
	}

	snap, call, owner := r.lookup()
	if snap != nil {
		return snap, nil
	}
	if !owner {
		<-call.done
		return call.snap, call.err
	}

	// The deferred commit and close run on success, error and panic alike:
	// waiters are always released, a panicking store leaves the preset
	// errLoadAborted for them, and the registration is cleared so the next read
	// retries. commit does not read the Clock (the expiry base was taken in
	// lookup), so a panicking Clock can only surface before a load registers.
	defer close(call.done)
	defer r.commit(call)

	snap, err := r.load()
	call.snap, call.err = snap, err
	return snap, err
}

// lookup runs the locked part of a cached read. It returns the cached snapshot
// on a hit; otherwise the in-flight load of the current generation, with owner
// set when the caller registered it and must run it. The load start time is read
// before the load is registered, so a panicking Clock leaves no half-registered
// load behind; r.mu is released by defer so it cannot leave the mutex held either.
func (r *Resolver) lookup() (snap *snapshot, call *loadCall, owner bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cached != nil && !r.expired() {
		return r.cached, nil, false
	}
	if r.inflight != nil {
		// invalidate detaches the in-flight load, so a registered load always
		// belongs to the current generation.
		r.inflight.waiters++
		return nil, r.inflight, false
	}
	start := r.clock.Now()
	r.inflight = &loadCall{done: make(chan struct{}), gen: r.gen, start: start, err: errLoadAborted}
	return nil, r.inflight, true
}

// commit clears call's registration if it is still current and caches its
// result when the load succeeded and its generation is still current. The expiry
// counts from the load start, so a load that outlived the TTL is cached already
// expired and the next read reloads. It does not consult the Clock; r.mu is
// still released by defer so no panic can leave it held.
func (r *Resolver) commit(call *loadCall) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.inflight == call {
		r.inflight = nil
	}
	if call.err == nil && call.gen == r.gen {
		r.cached = call.snap
		r.expiresAt = call.start.Add(r.cacheTTL)
	}
}

// load reads every record from the store and builds a snapshot. It must be
// called without r.mu held.
func (r *Resolver) load() (*snapshot, error) {
	providers, err := r.store.AllProviders()
	if err != nil {
		return nil, storeerr.Wrap("load dynamic providers", err)
	}
	return buildSnapshot(providers), nil
}

// buildSnapshot normalizes a store listing into a snapshot. It builds byScheme
// first, then derives ordered from it so the two views stay consistent
// (deduplicated, nil/empty-scheme/disabled-filtered, scheme-ordered) even when a
// store implementation returns duplicate or unsorted records.
func buildSnapshot(providers []*Provider) *snapshot {
	snap := &snapshot{byScheme: make(map[string]*Provider, len(providers))}
	for _, provider := range providers {
		if provider == nil || !provider.Enabled || provider.Scheme == "" {
			continue
		}
		snap.byScheme[provider.Scheme] = provider
	}
	ordered := make([]string, 0, len(snap.byScheme))
	for scheme := range snap.byScheme {
		ordered = append(ordered, scheme)
	}
	sort.Strings(ordered)
	snap.ordered = make([]*Provider, 0, len(ordered))
	for _, scheme := range ordered {
		snap.ordered = append(snap.ordered, snap.byScheme[scheme])
	}
	return snap
}

// expired reports whether the cached snapshot has passed its absolute expiry.
// Callers hold r.mu.
func (r *Resolver) expired() bool {
	return !r.expiresAt.IsZero() && !r.clock.Now().Before(r.expiresAt)
}

// invalidate drops the cached snapshot, bumps the generation so a load already
// in flight cannot write its (possibly stale) result back, and detaches that
// load so the next read starts a fresh one instead of joining it.
func (r *Resolver) invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cached = nil
	r.expiresAt = time.Time{}
	r.gen++
	r.inflight = nil
}
