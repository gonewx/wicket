// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dynamicscheme

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func provider(scheme string, enabled bool) *Provider {
	return &Provider{
		Scheme:      scheme,
		DisplayName: scheme + " display",
		Enabled:     enabled,
		Protocol:    "oidc",
		Config:      map[string]string{"authority": "https://" + scheme + ".example"},
	}
}

func TestProviderCloneIsolatesConfig(t *testing.T) {
	t.Parallel()

	original := provider("a", true)
	dup := original.clone()
	dup.Config["authority"] = "mutated"
	if original.Config["authority"] == "mutated" {
		t.Fatal("clone shares the Config map with the original")
	}
	if dup.Scheme != original.Scheme || dup.Protocol != original.Protocol {
		t.Fatal("clone lost scalar fields")
	}
	if (*Provider)(nil).clone() != nil {
		t.Fatal("nil clone should be nil")
	}
}

func TestMemoryStoreCopiesOnWriteAndRead(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	in := provider("a", true)
	if err := store.PutProvider(in); err != nil {
		t.Fatalf("PutProvider: %v", err)
	}
	// Mutating the input after Put must not affect stored state.
	in.Config["authority"] = "mutated-input"

	got, err := store.GetProvider("a")
	if err != nil || got == nil {
		t.Fatalf("GetProvider: got=%v err=%v", got, err)
	}
	if got.Config["authority"] != "https://a.example" {
		t.Fatalf("stored record reflects post-Put input mutation: %q", got.Config["authority"])
	}
	// Mutating the returned copy must not affect stored state.
	got.Config["authority"] = "mutated-output"
	again, _ := store.GetProvider("a")
	if again.Config["authority"] != "https://a.example" {
		t.Fatalf("stored record reflects post-Get output mutation: %q", again.Config["authority"])
	}
}

func TestMemoryStoreLifecycle(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T, s *MemoryStore){
		"get absent returns nil": func(t *testing.T, s *MemoryStore) {
			got, err := s.GetProvider("missing")
			if err != nil || got != nil {
				t.Fatalf("got=%v err=%v, want nil,nil", got, err)
			}
		},
		"put empty scheme rejected": func(t *testing.T, s *MemoryStore) {
			if err := s.PutProvider(&Provider{Scheme: ""}); err == nil {
				t.Fatal("empty scheme should be rejected")
			}
		},
		"put nil rejected": func(t *testing.T, s *MemoryStore) {
			if err := s.PutProvider(nil); err == nil {
				t.Fatal("nil provider should be rejected")
			}
		},
		"upsert replaces": func(t *testing.T, s *MemoryStore) {
			_ = s.PutProvider(provider("a", true))
			replacement := provider("a", false)
			replacement.DisplayName = "replaced"
			_ = s.PutProvider(replacement)
			got, _ := s.GetProvider("a")
			if got.DisplayName != "replaced" || got.Enabled {
				t.Fatalf("upsert did not replace: %+v", got)
			}
		},
		"delete absent is no-op": func(t *testing.T, s *MemoryStore) {
			if err := s.DeleteProvider("missing"); err != nil {
				t.Fatalf("delete absent: %v", err)
			}
		},
		"delete removes": func(t *testing.T, s *MemoryStore) {
			_ = s.PutProvider(provider("a", true))
			_ = s.DeleteProvider("a")
			got, _ := s.GetProvider("a")
			if got != nil {
				t.Fatal("delete did not remove")
			}
		},
		"all is ordered": func(t *testing.T, s *MemoryStore) {
			_ = s.PutProvider(provider("c", true))
			_ = s.PutProvider(provider("a", true))
			_ = s.PutProvider(provider("b", false))
			all, err := s.AllProviders()
			if err != nil {
				t.Fatalf("AllProviders: %v", err)
			}
			if len(all) != 3 || all[0].Scheme != "a" || all[1].Scheme != "b" || all[2].Scheme != "c" {
				t.Fatalf("AllProviders not sorted: %v", schemes(all))
			}
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run(t, NewMemoryStore())
		})
	}
}

func TestMemoryStoreConcurrentAccess(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			scheme := fmt.Sprintf("s%d", i%10)
			_ = store.PutProvider(provider(scheme, true))
			_, _ = store.GetProvider(scheme)
			_, _ = store.AllProviders()
			if i%3 == 0 {
				_ = store.DeleteProvider(scheme)
			}
		}(i)
	}
	wg.Wait()
}

func TestResolverDisabled(t *testing.T) {
	t.Parallel()

	r := NewResolver(NewMemoryStore(), newFakeClock(), false, time.Minute)
	if r.Enabled() {
		t.Fatal("resolver should report disabled")
	}
	if _, ok, err := r.Get("a"); ok || err != nil {
		t.Fatalf("disabled Get = ok:%v err:%v, want false,nil", ok, err)
	}
	if all, err := r.All(); all != nil || err != nil {
		t.Fatalf("disabled All = %v,%v, want nil,nil", all, err)
	}
	if err := r.Register(provider("a", true)); err == nil {
		t.Fatal("disabled Register should error")
	}
	if err := r.Remove("a"); err == nil {
		t.Fatal("disabled Remove should error")
	}
}

func TestResolverEnabledResolution(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	_ = store.PutProvider(provider("live", true))
	_ = store.PutProvider(provider("off", false))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	if _, ok, err := r.Get("live"); !ok || err != nil {
		t.Fatalf("Get live = ok:%v err:%v, want true,nil", ok, err)
	}
	if _, ok, _ := r.Get("off"); ok {
		t.Fatal("individually-disabled provider should not resolve")
	}
	if _, ok, _ := r.Get("missing"); ok {
		t.Fatal("missing provider should not resolve")
	}
	all, err := r.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) != 1 || all[0].Scheme != "live" {
		t.Fatalf("All = %v, want [live]", schemes(all))
	}
	// Store still exposes the disabled row for a management surface.
	stored, _ := store.AllProviders()
	if len(stored) != 2 {
		t.Fatalf("store AllProviders = %d, want 2 (including disabled)", len(stored))
	}
}

func TestResolverRegisterRemove(t *testing.T) {
	t.Parallel()

	r := NewResolver(NewMemoryStore(), newFakeClock(), true, time.Minute)
	if err := r.Register(provider("a", true)); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, ok, _ := r.Get("a"); !ok {
		t.Fatal("registered provider should resolve immediately (cache invalidated)")
	}
	if err := r.Remove("a"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, ok, _ := r.Get("a"); ok {
		t.Fatal("removed provider should not resolve immediately")
	}
}

func TestResolverCacheTTL(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	_ = store.PutProvider(provider("a", true))
	clock := newFakeClock()
	r := NewResolver(store, clock, true, time.Minute)

	// Prime the cache.
	if _, ok, _ := r.Get("a"); !ok {
		t.Fatal("expected a to resolve")
	}
	// A direct store write (bypassing Register) is not seen within the TTL.
	_ = store.PutProvider(provider("b", true))
	if _, ok, _ := r.Get("b"); ok {
		t.Fatal("store change should not be visible within TTL")
	}
	// After the TTL elapses the reload sees it.
	clock.advance(2 * time.Minute)
	if _, ok, _ := r.Get("b"); !ok {
		t.Fatal("store change should be visible after TTL")
	}
}

func TestResolverCacheDisabled(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	clock := newFakeClock()
	r := NewResolver(store, clock, true, 0) // caching disabled

	_ = store.PutProvider(provider("a", true))
	if _, ok, _ := r.Get("a"); !ok {
		t.Fatal("with caching disabled a direct store write is seen immediately")
	}
}

func TestResolverConcurrent(t *testing.T) {
	t.Parallel()

	r := NewResolver(NewMemoryStore(), newFakeClock(), true, time.Millisecond)
	var wg sync.WaitGroup
	var errs atomic.Int64
	for i := range 50 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			scheme := fmt.Sprintf("s%d", i%10)
			if err := r.Register(provider(scheme, true)); err != nil {
				errs.Add(1)
			}
			_, _, _ = r.Get(scheme)
			_, _ = r.All()
			if i%3 == 0 {
				_ = r.Remove(scheme)
			}
		}(i)
	}
	wg.Wait()
	if errs.Load() != 0 {
		t.Fatalf("unexpected register errors: %d", errs.Load())
	}
}

func schemes(providers []*Provider) []string {
	out := make([]string, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.Scheme)
	}
	return out
}

// scriptedStore is a ProviderStore whose AllProviders output is fully
// controlled, used to exercise resolver robustness against store types that
// violate the store contract (duplicate keys, unsorted, empty scheme).
type scriptedStore struct{ all []*Provider }

func (s scriptedStore) GetProvider(string) (*Provider, error) { return nil, nil }
func (s scriptedStore) AllProviders() ([]*Provider, error)    { return s.all, nil }
func (s scriptedStore) PutProvider(*Provider) error           { return nil }
func (s scriptedStore) DeleteProvider(string) error           { return nil }

func TestNewResolverNilSeamGuards(t *testing.T) {
	t.Parallel()

	// A nil store must not panic on the enabled path; it falls back to an empty
	// in-memory store.
	rStore := NewResolver(nil, newFakeClock(), true, time.Minute)
	if _, ok, err := rStore.Get("a"); ok || err != nil {
		t.Fatalf("nil-store Get = ok:%v err:%v, want false,nil", ok, err)
	}
	if all, err := rStore.All(); len(all) != 0 || err != nil {
		t.Fatalf("nil-store All = %v,%v, want empty,nil", all, err)
	}
	if err := rStore.Register(provider("a", true)); err != nil {
		t.Fatalf("nil-store Register into fallback store: %v", err)
	}

	// A nil clock with a positive TTL must not panic: caching is disabled so the
	// clock is never read.
	rClock := NewResolver(NewMemoryStore(), nil, true, time.Minute)
	_ = rClock.Register(provider("a", true))
	if _, ok, err := rClock.Get("a"); !ok || err != nil {
		t.Fatalf("nil-clock Get = ok:%v err:%v, want true,nil", ok, err)
	}
}

func TestResolverSnapshotRobustAgainstMisbehavingStore(t *testing.T) {
	t.Parallel()

	// Store returns duplicate schemes, unsorted order, an empty-scheme row, a nil
	// entry, and a disabled row — all of which the resolver must normalize.
	store := scriptedStore{all: []*Provider{
		provider("c", true),
		provider("a", true),
		provider("a", true),  // duplicate key
		provider("", true),   // empty scheme
		nil,                  // nil entry
		provider("b", false), // individually disabled
	}}
	r := NewResolver(store, newFakeClock(), true, 0) // caching off: reload every read

	all, err := r.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	// Deduplicated (a once), empty scheme filtered, disabled filtered, sorted.
	if got := schemes(all); len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("All = %v, want [a c] (deduped, empty-filtered, sorted)", got)
	}
	// Get must be self-consistent with All: empty scheme absent, present ones hit.
	if _, ok, _ := r.Get(""); ok {
		t.Fatal("empty-scheme record must not resolve")
	}
	if _, ok, _ := r.Get("a"); !ok {
		t.Fatal("scheme a should resolve")
	}
	if _, ok, _ := r.Get("b"); ok {
		t.Fatal("disabled scheme b must not resolve")
	}
}

// testWait bounds every wait in the lock-scope tests so a regression fails
// instead of hanging the test binary.
const testWait = 5 * time.Second

// gatedStore wraps a MemoryStore. Each AllProviders call reads the inner store
// first, reports its 0-based call index on entered, then blocks until the test
// releases that call; it then returns what it read (or the scripted error or
// panic). This models a slow store whose result was read before a concurrent
// write but returned after it.
type gatedStore struct {
	*MemoryStore

	calls   atomic.Int32
	entered chan int

	mu     sync.Mutex
	gates  map[int]chan struct{}
	open   bool
	errs   map[int]error
	panics map[int]bool
}

func newGatedStore() *gatedStore {
	return &gatedStore{
		MemoryStore: NewMemoryStore(),
		entered:     make(chan int, 256),
		gates:       map[int]chan struct{}{},
		errs:        map[int]error{},
		panics:      map[int]bool{},
	}
}

func (s *gatedStore) gate(i int) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.gates[i]
	if !ok {
		g = make(chan struct{})
		if s.open {
			close(g)
		}
		s.gates[i] = g
	}
	return g
}

// release lets call i return.
func (s *gatedStore) release(i int) { close(s.gate(i)) }

// releaseAll lets every pending and future call return.
func (s *gatedStore) releaseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open = true
	for _, g := range s.gates {
		select {
		case <-g:
		default:
			close(g)
		}
	}
}

func (s *gatedStore) AllProviders() ([]*Provider, error) {
	i := int(s.calls.Add(1)) - 1
	providers, err := s.MemoryStore.AllProviders()
	gate := s.gate(i)
	s.entered <- i
	<-gate
	s.mu.Lock()
	scriptedErr, scriptedPanic := s.errs[i], s.panics[i]
	s.mu.Unlock()
	if scriptedPanic {
		panic("gated store panic")
	}
	if scriptedErr != nil {
		return nil, scriptedErr
	}
	return providers, err
}

// awaitEntered waits for the next AllProviders call to reach its gate.
func (s *gatedStore) awaitEntered(t *testing.T) int {
	t.Helper()
	select {
	case i := <-s.entered:
		return i
	case <-time.After(testWait):
		t.Fatal("timed out waiting for a store load to start")
		return -1
	}
}

// awaitWaiters waits until n reads have joined the resolver's in-flight load.
func awaitWaiters(t *testing.T, r *Resolver, n int) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for {
		r.mu.Lock()
		got := 0
		if r.inflight != nil {
			got = r.inflight.waiters
		}
		r.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %d of %d reads joined the in-flight load", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

type allResult struct {
	schemes []string
	err     error
}

// goAll runs r.All in a goroutine and returns a channel with its result.
func goAll(r *Resolver) <-chan allResult {
	ch := make(chan allResult, 1)
	go func() {
		all, err := r.All()
		ch <- allResult{schemes: schemes(all), err: err}
	}()
	return ch
}

func awaitAll(t *testing.T, ch <-chan allResult) allResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(testWait):
		t.Fatal("timed out waiting for a read to return")
		return allResult{}
	}
}

// awaitReturn fails the test unless fn returns within the wait bound.
func awaitReturn(t *testing.T, what string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(testWait):
		t.Fatalf("%s blocked while a store load was in flight", what)
	}
}

func equalSchemes(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestResolverCoalescesConcurrentColdLoads(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	first := goAll(r)
	store.awaitEntered(t)
	const joiners = 8
	results := make([]<-chan allResult, 0, joiners)
	for range joiners {
		results = append(results, goAll(r))
	}
	awaitWaiters(t, r, joiners)
	store.release(0)

	for _, ch := range append(results, first) {
		res := awaitAll(t, ch)
		if res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("coalesced read = %v,%v, want [a],nil", res.schemes, res.err)
		}
	}
	if got := store.calls.Load(); got != 1 {
		t.Fatalf("AllProviders calls = %d, want 1 (concurrent cold reads share one load)", got)
	}
}

func TestResolverUncachedReadsLoadInParallel(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	r := NewResolver(store, newFakeClock(), true, 0) // caching disabled

	const readers = 4
	results := make([]<-chan allResult, 0, readers)
	for range readers {
		results = append(results, goAll(r))
	}
	// Every reader must be inside AllProviders at the same time: none is
	// serialized behind another's I/O.
	for range readers {
		store.awaitEntered(t)
	}
	store.releaseAll()
	for _, ch := range results {
		if res := awaitAll(t, ch); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("uncached read = %v,%v, want [a],nil", res.schemes, res.err)
		}
	}
	if got := store.calls.Load(); got != readers {
		t.Fatalf("AllProviders calls = %d, want %d (no coalescing without a cache)", got, readers)
	}
}

func TestResolverWritesNotBlockedByLoadAndStaleLoadNotCached(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	_ = store.PutProvider(provider("x", true))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	// A load reads {a, x} and blocks before returning.
	stale := goAll(r)
	store.awaitEntered(t)

	// Register and Remove return while the load is still blocked.
	awaitReturn(t, "Register", func() error { return r.Register(provider("b", true)) })
	awaitReturn(t, "Remove", func() error { return r.Remove("x") })

	// The stale load completes after the writes; its reader gets what it read.
	store.release(0)
	if res := awaitAll(t, stale); res.err != nil || !equalSchemes(res.schemes, "a", "x") {
		t.Fatalf("stale read = %v,%v, want [a x],nil", res.schemes, res.err)
	}

	// A read after the writes must not be served the stale result from cache.
	store.releaseAll()
	all, err := r.All()
	if err != nil || !equalSchemes(schemes(all), "a", "b") {
		t.Fatalf("read after writes = %v,%v, want [a b],nil", schemes(all), err)
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2 (stale load result must not be cached)", got)
	}
}

func TestResolverReadAfterInvalidateStartsFreshLoad(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	old := goAll(r)
	store.awaitEntered(t)
	awaitReturn(t, "Register", func() error { return r.Register(provider("b", true)) })

	// A read started after Register must not join the old-generation load: it
	// starts its own load and completes while the old one is still blocked.
	fresh := goAll(r)
	if i := store.awaitEntered(t); i != 1 {
		t.Fatalf("fresh read entered load %d, want 1", i)
	}
	store.release(1)
	if res := awaitAll(t, fresh); res.err != nil || !equalSchemes(res.schemes, "a", "b") {
		t.Fatalf("fresh read = %v,%v, want [a b],nil", res.schemes, res.err)
	}

	// The older load finishes last; it must not overwrite the newer cache.
	store.release(0)
	if res := awaitAll(t, old); res.err != nil || !equalSchemes(res.schemes, "a") {
		t.Fatalf("old read = %v,%v, want [a],nil", res.schemes, res.err)
	}
	all, err := r.All()
	if err != nil || !equalSchemes(schemes(all), "a", "b") {
		t.Fatalf("cached read = %v,%v, want [a b],nil", schemes(all), err)
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2 (newer cache served)", got)
	}
}

func TestResolverStoreErrorSharedAndNotCached(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	boom := errors.New("store unavailable")
	store.errs[0] = boom
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	first := goAll(r)
	store.awaitEntered(t)
	const joiners = 3
	results := make([]<-chan allResult, 0, joiners)
	for range joiners {
		results = append(results, goAll(r))
	}
	awaitWaiters(t, r, joiners)
	store.release(0)
	for _, ch := range append(results, first) {
		if res := awaitAll(t, ch); !errors.Is(res.err, boom) {
			t.Fatalf("read during failing load err = %v, want %v", res.err, boom)
		}
	}

	// The error is not cached: the next read retries and succeeds.
	store.releaseAll()
	all, err := r.All()
	if err != nil || !equalSchemes(schemes(all), "a") {
		t.Fatalf("retry read = %v,%v, want [a],nil", schemes(all), err)
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2", got)
	}
}

func TestResolverStorePanicReleasesWaiters(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	store.panics[0] = true
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_, _ = r.All()
	}()
	store.awaitEntered(t)
	waiter := goAll(r)
	awaitWaiters(t, r, 1)
	store.release(0)

	select {
	case v := <-recovered:
		if v == nil {
			t.Fatal("initiating read should propagate the store panic")
		}
	case <-time.After(testWait):
		t.Fatal("timed out waiting for the panicking read")
	}
	if res := awaitAll(t, waiter); !errors.Is(res.err, errLoadAborted) {
		t.Fatalf("waiter of a panicked load err = %v, want %v", res.err, errLoadAborted)
	}

	// The in-flight registration is cleared: the next read retries.
	store.releaseAll()
	all, err := r.All()
	if err != nil || !equalSchemes(schemes(all), "a") {
		t.Fatalf("retry read = %v,%v, want [a],nil", schemes(all), err)
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2", got)
	}
}

func TestResolverDetachedLoadServesItsWaiters(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	first := goAll(r)
	store.awaitEntered(t)
	const joiners = 3
	results := []<-chan allResult{first}
	for range joiners {
		results = append(results, goAll(r))
	}
	awaitWaiters(t, r, joiners)

	// Register detaches the load the reads already joined.
	awaitReturn(t, "Register", func() error { return r.Register(provider("b", true)) })
	store.release(0)
	for _, ch := range results {
		if res := awaitAll(t, ch); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("detached-load read = %v,%v, want [a],nil", res.schemes, res.err)
		}
	}

	// A later read loads again and sees the change.
	store.releaseAll()
	all, err := r.All()
	if err != nil || !equalSchemes(schemes(all), "a", "b") {
		t.Fatalf("read after Register = %v,%v, want [a b],nil", schemes(all), err)
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2", got)
	}
}

func TestResolverStaleLoadKeepsNewerRegistration(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	_ = store.PutProvider(provider("a", true))
	r := NewResolver(store, newFakeClock(), true, time.Minute)

	old := goAll(r) // L0, generation 0
	store.awaitEntered(t)
	awaitReturn(t, "Register", func() error { return r.Register(provider("b", true)) })
	fresh := goAll(r) // L1, generation 1
	if i := store.awaitEntered(t); i != 1 {
		t.Fatalf("fresh read entered load %d, want 1", i)
	}

	// L0 finishes first; it must not clear L1's registration.
	store.release(0)
	if res := awaitAll(t, old); res.err != nil || !equalSchemes(res.schemes, "a") {
		t.Fatalf("old read = %v,%v, want [a],nil", res.schemes, res.err)
	}
	third := goAll(r)
	awaitWaiters(t, r, 1)
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2 (third read joins L1)", got)
	}

	store.release(1)
	for _, ch := range []<-chan allResult{fresh, third} {
		if res := awaitAll(t, ch); res.err != nil || !equalSchemes(res.schemes, "a", "b") {
			t.Fatalf("L1 read = %v,%v, want [a b],nil", res.schemes, res.err)
		}
	}
	if got := store.calls.Load(); got != 2 {
		t.Fatalf("AllProviders calls = %d, want 2", got)
	}
}

// TestResolverCacheExpiryCountsFromLoadStart pins that the cache TTL counts from
// when the store load began, not when it returned: a slow load eats into the
// TTL instead of extending how long its snapshot is served.
func TestResolverCacheExpiryCountsFromLoadStart(t *testing.T) {
	t.Parallel()

	t.Run("slow load", func(t *testing.T) {
		t.Parallel()

		store := newGatedStore()
		t.Cleanup(store.releaseAll)
		_ = store.PutProvider(provider("a", true))
		clock := newFakeClock()
		r := NewResolver(store, clock, true, time.Minute)

		first := goAll(r)
		store.awaitEntered(t)
		clock.advance(50 * time.Second) // the load takes 50s by the injected clock
		store.release(0)
		if res := awaitAll(t, first); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("first read = %v,%v, want [a],nil", res.schemes, res.err)
		}

		// 61s since the load began (only 11s since it returned): expired.
		clock.advance(11 * time.Second)
		second := goAll(r)
		// A reload blocks on its gate, so the read can only return first when
		// it was served from the cache.
		select {
		case i := <-store.entered:
			store.release(i)
		case res := <-second:
			t.Fatalf("read 61s after load start was served from cache (%v,%v); want a reload", res.schemes, res.err)
		case <-time.After(testWait):
			t.Fatal("timed out waiting for the post-expiry read")
		}
		if res := awaitAll(t, second); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("second read = %v,%v, want [a],nil", res.schemes, res.err)
		}
		if got := store.calls.Load(); got != 2 {
			t.Fatalf("AllProviders calls = %d, want 2 (expiry counts from load start)", got)
		}
	})

	t.Run("fast load stays cached within TTL", func(t *testing.T) {
		t.Parallel()

		store := newGatedStore()
		t.Cleanup(store.releaseAll)
		_ = store.PutProvider(provider("a", true))
		clock := newFakeClock()
		r := NewResolver(store, clock, true, time.Minute)

		first := goAll(r)
		store.awaitEntered(t)
		store.release(0)
		if res := awaitAll(t, first); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("first read = %v,%v, want [a],nil", res.schemes, res.err)
		}

		clock.advance(59 * time.Second)
		if res := awaitAll(t, goAll(r)); res.err != nil || !equalSchemes(res.schemes, "a") {
			t.Fatalf("cached read = %v,%v, want [a],nil", res.schemes, res.err)
		}
		if got := store.calls.Load(); got != 1 {
			t.Fatalf("AllProviders calls = %d, want 1 (fast load served from cache within TTL)", got)
		}
	})
}

// panicClock wraps fakeClock and panics on the Now() call with index panicAt
// (0-based).
type panicClock struct {
	*fakeClock
	calls   atomic.Int32
	panicAt int32
}

func (c *panicClock) Now() time.Time {
	if c.calls.Add(1)-1 == c.panicAt {
		panic("clock panic")
	}
	return c.fakeClock.Now()
}

// TestResolverClockPanicLeavesNoHalfRegisteredLoad pins that the load start is
// read before the in-flight load is registered: a Clock panicking at that read
// must not leave a registered load nobody runs, which would block every later
// read on its done channel.
func TestResolverClockPanicLeavesNoHalfRegisteredLoad(t *testing.T) {
	t.Parallel()

	store := newGatedStore()
	t.Cleanup(store.releaseAll)
	store.releaseAll()
	_ = store.PutProvider(provider("a", true))
	// On a cold cache the first Now() call is the load-start read in lookup.
	clock := &panicClock{fakeClock: newFakeClock(), panicAt: 0}
	r := NewResolver(store, clock, true, time.Minute)

	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_, _ = r.All()
	}()
	select {
	case v := <-recovered:
		if v == nil {
			t.Fatal("cache-missing read should propagate the clock panic")
		}
	case <-time.After(testWait):
		t.Fatal("timed out waiting for the panicking read")
	}

	res := awaitAll(t, goAll(r))
	if res.err != nil || !equalSchemes(res.schemes, "a") {
		t.Fatalf("read after clock panic = %v,%v, want [a],nil", res.schemes, res.err)
	}
	if got := store.calls.Load(); got != 1 {
		t.Fatalf("AllProviders calls = %d, want 1", got)
	}
}
