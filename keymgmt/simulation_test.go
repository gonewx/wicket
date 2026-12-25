// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/dp"
)

const day = 24 * time.Hour

// skewedClock is an instance's view of the shared virtual clock.
type skewedClock struct {
	base   *fakeClock
	offset time.Duration
}

func (c skewedClock) Now() time.Time { return c.base.Now().Add(c.offset) }

// keyring is a reversible protection provider that protects with one key
// number and recovers with a set of them, so instances with the same,
// disjoint or overlapping key sets can be modelled. A positive limit cuts the
// protected output to that many bytes.
type keyring struct {
	write uint32
	read  []uint32
	limit int
}

func ring(write uint32, alsoRead ...uint32) keyring {
	return keyring{write: write, read: append([]uint32{write}, alsoRead...)}
}

func (k keyring) Create(string) dp.DataProtector { return k }

func (k keyring) Protect(data []byte) []byte {
	out := []byte{byte(k.write >> 24), byte(k.write >> 16), byte(k.write >> 8), byte(k.write)}
	for _, b := range data {
		out = append(out, b^0xA7)
	}
	if k.limit > 0 && len(out) > k.limit {
		out = out[:k.limit]
	}
	return out
}

func (k keyring) Unprotect(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, errors.New("short payload")
	}
	number := uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	for _, n := range k.read {
		if n == number {
			out := make([]byte, 0, len(data)-4)
			for _, b := range data[4:] {
				out = append(out, b^0xA7)
			}
			return out, nil
		}
	}
	return nil, errors.New("unknown protection key")
}

// simStore wraps the in-memory store with the faults the simulations need.
type simStore struct {
	inner *MemoryRecordStore
	clock *fakeClock
	// readDelay makes List answer with the state of that long ago.
	readDelay time.Duration
	// dropPrivate loses the private column of every record it returns.
	dropPrivate bool
	// hidden makes List return nothing.
	hidden bool

	mu      sync.Mutex
	creates int
	history []storeState
}

type storeState struct {
	at      time.Time
	records []*Record
}

func newSimStore(clock *fakeClock) *simStore {
	return &simStore{inner: NewMemoryRecordStore(), clock: clock}
}

func (s *simStore) snapshotLocked() {
	if s.readDelay == 0 {
		return
	}
	records, _ := s.inner.List(context.Background())
	s.history = append(s.history, storeState{at: s.clock.Now(), records: records})
}

func (s *simStore) List(ctx context.Context) ([]*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hidden {
		return nil, nil
	}
	if s.readDelay == 0 {
		records, err := s.inner.List(ctx)
		if s.dropPrivate {
			for _, r := range records {
				r.ProtectedPrivateMaterial = nil
			}
		}
		return records, err
	}
	horizon := s.clock.Now().Add(-s.readDelay)
	for len(s.history) > 1 && !s.history[1].at.After(horizon) {
		s.history = s.history[1:]
	}
	if len(s.history) == 0 || s.history[0].at.After(horizon) {
		return nil, nil
	}
	out := make([]*Record, 0, len(s.history[0].records))
	for _, r := range s.history[0].records {
		out = append(out, copyRecord(r))
	}
	return out, nil
}

func (s *simStore) Get(ctx context.Context, handle string) (*Record, error) {
	return s.inner.Get(ctx, handle)
}

func (s *simStore) Create(ctx context.Context, record *Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.inner.Create(ctx, record)
	if err == nil {
		s.creates++
		s.snapshotLocked()
	}
	return err
}

func (s *simStore) Update(ctx context.Context, record *Record, version uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.inner.Update(ctx, record, version)
	if err == nil {
		s.snapshotLocked()
	}
	return err
}

func (s *simStore) Delete(ctx context.Context, handle string) error {
	return s.inner.Delete(ctx, handle)
}

func (s *simStore) created() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.creates
}

func (s *simStore) setDropPrivate(drop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropPrivate = drop
}

func allRecords(t testing.TB, store RecordStore) []*Record {
	t.Helper()
	records, err := store.List(context.Background())
	if err != nil {
		t.Fatalf("list records: %v", err)
	}
	return records
}

// unexpiredRecords counts the candidate and active records before NotAfter.
func unexpiredRecords(t testing.TB, store RecordStore, now time.Time) int {
	t.Helper()
	n := 0
	for _, r := range allRecords(t, store) {
		if (r.Phase == PhaseCandidate || r.Phase == PhaseActive) && (r.NotAfter.IsZero() || now.Before(r.NotAfter)) {
			n++
		}
	}
	return n
}

// instanceStore counts the keys one instance creates, and those it created
// without a publication period.
type instanceStore struct {
	RecordStore
	mu         sync.Mutex
	creates    int
	bootstraps int
}

func (s *instanceStore) Create(ctx context.Context, record *Record) error {
	err := s.RecordStore.Create(ctx, record)
	if err == nil {
		s.mu.Lock()
		s.creates++
		if !record.NotBefore.After(record.CreatedAt) {
			s.bootstraps++
		}
		s.mu.Unlock()
	}
	return err
}

func defaultsConfig() Config {
	return Config{
		Enabled:           true,
		AutoCreate:        true,
		AllowedAlgorithms: []string{AlgES256},
		DefaultAlgorithm:  AlgES256,
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

type instanceSpec struct {
	name     string
	cfg      Config
	provider dp.DataProtectionProvider
	offset   time.Duration
}

type simInstance struct {
	name     string
	manager  *Manager
	store    *instanceStore
	failures int
	kids     map[string]bool
}

type simResult struct {
	created      int
	maxUnexpired int
	missing      int // after the first hour
	early        int // within the first hour
	steps        int
	instances    []*simInstance
}

func (r simResult) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "steps=%d created=%d maxUnexpired=%d missing=%d early=%d", r.steps, r.created, r.maxUnexpired, r.missing, r.early)
	for _, in := range r.instances {
		fmt.Fprintf(&b, " %s{failures=%d bootstraps=%d kids=%d}", in.name, in.failures, in.store.bootstraps, len(in.kids))
	}
	return b.String()
}

// simulate runs several instances over one store on a virtual clock. In each
// step every instance signs, in random order, and the key it chose must be in
// the key set every instance serves at that moment. The clock then moves by a
// random gap.
func simulate(t *testing.T, seed int64, store *simStore, clock *fakeClock, days int, minGap, maxGap time.Duration, specs ...instanceSpec) simResult {
	t.Helper()
	rng := mathrand.New(mathrand.NewSource(seed))
	ctx := context.Background()
	result := simResult{}
	for _, spec := range specs {
		view := &instanceStore{RecordStore: store}
		manager := NewManager(spec.cfg, view, spec.provider, skewedClock{clock, spec.offset}, rand.Reader, quietLogger())
		result.instances = append(result.instances, &simInstance{name: spec.name, manager: manager, store: view, kids: map[string]bool{}})
	}
	start := clock.Now()
	end := start.Add(time.Duration(days) * day)
	for clock.Now().Before(end) {
		result.steps++
		for _, i := range rng.Perm(len(result.instances)) {
			in := result.instances[i]
			signing, err := in.manager.SigningCandidates(ctx)
			in.manager.settle()
			if err != nil || len(signing) == 0 {
				in.failures++
				continue
			}
			kid := signing[0].Credential.Kid
			in.kids[kid] = true
			for _, other := range result.instances {
				if !publishes(other.manager, kid) {
					if clock.Now().Sub(start) < time.Hour {
						result.early++
					} else {
						result.missing++
					}
				}
			}
		}
		result.maxUnexpired = max(result.maxUnexpired, unexpiredRecords(t, store.inner, clock.Now()))
		clock.advance(minGap + time.Duration(rng.Int63n(int64(maxGap-minGap)+1)))
	}
	result.created = store.created()
	return result
}

func publishes(m *Manager, kid string) bool {
	keys, err := m.ValidationKeys(context.Background())
	m.settle()
	if err != nil {
		return false
	}
	for _, key := range keys {
		if key.KeyId == kid {
			return true
		}
	}
	return false
}

// simSeeds returns the seeds a simulation runs with.
func simSeeds() []int64 {
	if testing.Short() {
		return []int64{1}
	}
	return []int64{1, 2, 3}
}

// simDays shortens a simulation under -short to just past one rotation.
func simDays(days int) int {
	if testing.Short() && days > 100 {
		return 100
	}
	return days
}

// TestSimulatedInstancesAcrossRotations runs instances that share a store for
// hundreds of virtual days and checks that signing never fails, that every key
// in use is published by every instance, and that the number of keys stays
// small.
func TestSimulatedInstancesAcrossRotations(t *testing.T) {
	t.Parallel()

	twoAlgorithms := defaultsConfig()
	twoAlgorithms.AllowedAlgorithms = []string{AlgES256, AlgRS256}
	onlyRSA := defaultsConfig()
	onlyRSA.AllowedAlgorithms = []string{AlgRS256}
	onlyRSA.DefaultAlgorithm = AlgRS256
	shortCache := defaultsConfig()
	shortCache.CacheTTL = time.Minute
	monthly := defaultsConfig()
	monthly.RotationInterval = 30 * day
	monthly.ActivationLeadTime = 6 * time.Hour
	hourly := defaultsConfig()
	hourly.RotationInterval = time.Hour
	hourly.CacheTTL = time.Minute
	hourly.ClockSkew = time.Minute

	for name, tc := range map[string]struct {
		days           int
		minGap, maxGap time.Duration
		readDelay      time.Duration
		instances      []instanceSpec
		maxCreated     int
		maxUnexpired   int
		// maxBootstraps bounds the keys the named instance creates without a
		// publication period.
		maxBootstraps map[string]int
		// failuresAllowed is the number of failed signing calls accepted per
		// instance.
		failuresAllowed int
	}{
		"clocks within the allowed skew": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1), offset: 2 * time.Minute},
				{name: "c", cfg: defaultsConfig(), provider: ring(1), offset: 4 * time.Minute},
			},
			maxCreated: 5, maxUnexpired: 2,
		},
		"disjoint protection keys": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(2)},
			},
			maxCreated: 10, maxUnexpired: 4,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"one instance recovers both protection keys": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(2, 1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1)},
			},
			maxCreated: 10, maxUnexpired: 4,
			maxBootstraps: map[string]int{"b": 1},
		},
		"one instance allows both algorithms": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: twoAlgorithms, provider: ring(1)},
				{name: "b", cfg: onlyRSA, provider: ring(1)},
			},
			maxCreated: 10, maxUnexpired: 4,
			maxBootstraps: map[string]int{"b": 1},
		},
		"clock ahead by seven minutes": {
			days: 100,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1), offset: 7 * time.Minute},
			},
			maxCreated: 3, maxUnexpired: 3,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"clock ahead by an hour": {
			days: 100,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1), offset: time.Hour},
			},
			maxCreated: 3, maxUnexpired: 3,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"clock ahead by an hour with a short cache": {
			days: 100,
			instances: []instanceSpec{
				{name: "a", cfg: shortCache, provider: ring(1)},
				{name: "b", cfg: shortCache, provider: ring(1), offset: time.Hour},
			},
			maxCreated: 3, maxUnexpired: 3,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"clock ahead by a hundred days": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1), offset: 100 * day},
			},
			maxCreated: 8, maxUnexpired: 4,
		},
		"different rotation settings, one instance recovers both protection keys": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: monthly, provider: ring(2, 1)},
			},
			maxCreated: 8, maxUnexpired: 5,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"different rotation settings, disjoint protection keys": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: monthly, provider: ring(2)},
			},
			maxCreated: 20, maxUnexpired: 5,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"different rotation settings, same protection key": {
			days: 400,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: monthly, provider: ring(1)},
			},
			maxCreated: 8, maxUnexpired: 5,
			maxBootstraps: map[string]int{"a": 1, "b": 1},
		},
		"hourly rotation": {
			days: 8, minGap: time.Minute, maxGap: 4 * time.Minute,
			instances: []instanceSpec{
				{name: "a", cfg: hourly, provider: ring(1)},
				{name: "b", cfg: hourly, provider: ring(1), offset: 50 * time.Second},
			},
			maxCreated: 205, maxUnexpired: 4,
		},
		"reads lag by a minute": {
			days: 200, readDelay: time.Minute,
			instances: []instanceSpec{
				{name: "a", cfg: defaultsConfig(), provider: ring(1)},
				{name: "b", cfg: defaultsConfig(), provider: ring(1)},
				{name: "c", cfg: defaultsConfig(), provider: ring(1)},
			},
			maxCreated: 12, maxUnexpired: 9, failuresAllowed: 2,
		},
	} {
		for _, seed := range simSeeds() {
			t.Run(fmt.Sprintf("%s/seed %d", name, seed), func(t *testing.T) {
				t.Parallel()
				minGap, maxGap := tc.minGap, tc.maxGap
				if maxGap == 0 {
					minGap, maxGap = 13*time.Minute, 4*time.Hour
				}
				clock := newFakeClock()
				store := newSimStore(clock)
				store.readDelay = tc.readDelay
				result := simulate(t, seed, store, clock, simDays(tc.days), minGap, maxGap, tc.instances...)
				t.Log(result)
				if result.missing != 0 {
					t.Errorf("a key in use was missing from a key set %d times after the first hour", result.missing)
				}
				if result.created > tc.maxCreated {
					t.Errorf("created %d keys, want at most %d", result.created, tc.maxCreated)
				}
				if result.maxUnexpired > tc.maxUnexpired {
					t.Errorf("up to %d unexpired records, want at most %d", result.maxUnexpired, tc.maxUnexpired)
				}
				for _, in := range result.instances {
					if in.failures > tc.failuresAllowed {
						t.Errorf("instance %s failed to sign %d times, want at most %d", in.name, in.failures, tc.failuresAllowed)
					}
					if limit, ok := tc.maxBootstraps[in.name]; ok && in.store.bootstraps > limit {
						t.Errorf("instance %s created %d keys without a publication period, want at most %d", in.name, in.store.bootstraps, limit)
					}
				}
			})
		}
	}
}

// restartRun drives a deployment that starts a new manager every interval and
// signs every step. provider returns the protection of the i-th start.
type restartRun struct {
	store    *simStore
	clock    *fakeClock
	cfg      Config
	interval time.Duration
	step     time.Duration
	logger   *slog.Logger
	provider func(i int) dp.DataProtectionProvider
	started  int
}

type restartResult struct {
	maxUnexpired int
	failures     int
}

func (r *restartRun) run(t *testing.T, total time.Duration) restartResult {
	t.Helper()
	var result restartResult
	logger := r.logger
	if logger == nil {
		logger = quietLogger()
	}
	end := r.clock.Now().Add(total)
	for ; r.clock.Now().Before(end); r.started++ {
		m := NewManager(r.cfg, r.store, r.provider(r.started), r.clock, rand.Reader, logger)
		stop := r.clock.Now().Add(r.interval)
		for r.clock.Now().Before(stop) && r.clock.Now().Before(end) {
			if _, err := m.SigningCandidates(context.Background()); err != nil {
				result.failures++
			}
			m.settle()
			result.maxUnexpired = max(result.maxUnexpired, unexpiredRecords(t, r.store.inner, r.clock.Now()))
			r.clock.advance(r.step)
		}
	}
	return result
}

// currentWait returns how long after now the next key may be created, by the
// documented rule: with n unexpired records, 2^(n-16) minutes after the newest.
func currentWait(t *testing.T, store RecordStore, now time.Time) time.Duration {
	t.Helper()
	n := unexpiredRecords(t, store, now)
	if n < 16 {
		return 0
	}
	var newest time.Time
	for _, r := range allRecords(t, store) {
		if (r.Phase == PhaseCandidate || r.Phase == PhaseActive) && now.Before(r.NotAfter) && r.CreatedAt.After(newest) {
			newest = r.CreatedAt
		}
	}
	return max(0, newest.Add(time.Duration(1<<(n-16))*time.Minute).Sub(now))
}

// recoverWithin calls a manager with stable protection every minute and fails
// unless it signs within limit.
func recoverWithin(t *testing.T, m *Manager, clock *fakeClock, limit time.Duration) time.Duration {
	t.Helper()
	start := clock.Now()
	for {
		_, err := m.SigningCandidates(context.Background())
		m.settle()
		elapsed := clock.Now().Sub(start)
		if err == nil {
			return elapsed
		}
		if elapsed > limit {
			t.Fatalf("no signing key %v after the cause was removed, want one within %v: %v", elapsed, limit, err)
		}
		clock.advance(time.Minute)
	}
}

func changingRings(i int) dp.DataProtectionProvider { return ring(uint32(i) + 1000) }

// TestProtectionKeyChangedOnEveryRestart keeps restarting with a new
// protection key: the number of records stays bounded, and signing recovers
// once the key is stable.
func TestProtectionKeyChangedOnEveryRestart(t *testing.T) {
	t.Parallel()

	days := 90
	if testing.Short() {
		days = 7
	}
	newRun := func() restartRun {
		clock := newFakeClock()
		return restartRun{
			store: newSimStore(clock), clock: clock, cfg: defaultsConfig(),
			interval: 5 * time.Minute, step: 5 * time.Minute, provider: changingRings,
		}
	}

	t.Run("bounded and recovers", func(t *testing.T) {
		t.Parallel()
		run := newRun()
		result := run.run(t, time.Duration(days)*day)
		t.Logf("created=%d maxUnexpired=%d", run.store.created(), result.maxUnexpired)
		if result.maxUnexpired > 32 {
			t.Fatalf("up to %d unexpired records, want at most 32", result.maxUnexpired)
		}
		if got := run.store.created(); got > 32 {
			t.Fatalf("created %d keys, want at most 32", got)
		}
		limit := currentWait(t, run.store, run.clock.Now()) + 2*time.Minute
		stable := NewManager(run.cfg, run.store, ring(7), run.clock, rand.Reader, quietLogger())
		t.Logf("recovered after %v of at most %v", recoverWithin(t, stable, run.clock, limit), limit)
	})

	t.Run("retaining the unusable records recovers at once", func(t *testing.T) {
		t.Parallel()
		run := newRun()
		run.run(t, 3*day)
		old := map[string]bool{}
		for _, r := range allRecords(t, run.store) {
			if r.Phase != PhaseActive && r.Phase != PhaseCandidate {
				continue
			}
			old[r.PublicID] = true
			r.Phase = PhaseRetained
			r.RetainUntil = r.NotAfter.Add(14 * day)
			if err := run.store.Update(context.Background(), r, r.Version); err != nil {
				t.Fatalf("retain: %v", err)
			}
		}
		stable := NewManager(run.cfg, run.store, ring(7), run.clock, rand.Reader, quietLogger())
		signing, err := stable.SigningCandidates(context.Background())
		if err != nil {
			t.Fatalf("signing after the records were retained: %v", err)
		}
		if old[signing[0].Credential.Kid] {
			t.Fatal("signs with a retained key")
		}
		for kid := range old {
			if !publishes(stable, kid) {
				t.Fatalf("retained key %s is no longer published", kid)
			}
		}
	})
}

// TestProtectionKeyChangedEveryFiveDays never fails to sign, and warns once
// the unusable records add up.
func TestProtectionKeyChangedEveryFiveDays(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	logs := &logRecorder{}
	run := restartRun{
		store: newSimStore(clock), clock: clock, cfg: defaultsConfig(),
		interval: 5 * day, step: 30 * time.Minute, provider: changingRings, logger: logs.logger(),
	}
	run.run(t, 40*day)
	if got := logs.count(slog.LevelWarn, "unexpired"); got != 0 {
		t.Fatalf("%d warnings about the number of records at %d records, want none", got, run.store.created())
	}
	total := 160 * day
	if testing.Short() {
		total = 10 * day
	}
	result := run.run(t, total)
	if logs.count(slog.LevelWarn, "unexpired") == 0 {
		t.Fatal("no warning about the number of unexpired records from the ninth key on")
	}
	if result.failures != 0 {
		t.Fatalf("signing failed %d times", result.failures)
	}
	if result.maxUnexpired > 19 {
		t.Fatalf("up to %d unexpired records, want at most 19", result.maxUnexpired)
	}
}

// TestClockSetBackOnEveryRestart restarts with the clock ten minutes further
// back and a new protection key each time, so no stored record is ever in the
// past: only the absolute limit bounds the number of keys.
func TestClockSetBackOnEveryRestart(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	for i := 0; i < 500; i++ {
		m := NewManager(defaultsConfig(), store, changingRings(i), clock, rand.Reader, quietLogger())
		_, _ = m.SigningCandidates(context.Background())
		m.settle()
		clock.advance(-10 * time.Minute)
	}
	if got := store.created(); got > 48 {
		t.Fatalf("created %d keys, want at most 48", got)
	}
}

// TestManyInstancesWithTheirOwnProtectionKeys starts 24 instances that share a
// store but no protection key: all of them end up signing.
func TestManyInstancesWithTheirOwnProtectionKeys(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	var managers []*Manager
	for i := 0; i < 24; i++ {
		managers = append(managers, NewManager(defaultsConfig(), store, changingRings(i), clock, rand.Reader, quietLogger()))
	}
	round := func() (failures int) {
		for _, m := range managers {
			if _, err := m.SigningCandidates(context.Background()); err != nil {
				failures++
			}
			m.settle()
		}
		return failures
	}
	for i := 0; i < 5*60; i++ {
		round()
		clock.advance(time.Minute)
	}
	days := 200
	if testing.Short() {
		days = 95
	}
	highest := 0
	for i := 0; i < days*12; i++ {
		if failures := round(); failures != 0 {
			t.Fatalf("%d instances cannot sign %d hours after the start", failures, 5+2*i)
		}
		highest = max(highest, unexpiredRecords(t, store.inner, clock.Now()))
		clock.advance(2 * time.Hour)
	}
	if highest > 48 {
		t.Fatalf("up to %d unexpired records, want at most 48", highest)
	}
}
