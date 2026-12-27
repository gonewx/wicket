// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/dp"
)

func newDefaultsManager(store RecordStore, clock Clock, provider keyring) *Manager {
	return NewManager(defaultsConfig(), store, provider, clock, rand.Reader, quietLogger())
}

func TestUnreadableActiveKeyIsReplacedOnce(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	old := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-10 * day)
		r.NotBefore = clock.Now().Add(-9 * day)
		r.NotAfter = clock.Now().Add(80 * day)
	})
	m := newDefaultsManager(store, clock, ring(2))
	kid := signingKid(t, m)
	if kid == old.PublicID {
		t.Fatal("signs with a key it cannot recover")
	}
	for i := 0; i < 3; i++ {
		clock.advance(6 * time.Minute)
		if got := signingKid(t, m); got != kid {
			t.Fatalf("refresh %d switched keys", i)
		}
	}
	if got := len(allRecords(t, store)); got != 2 {
		t.Fatalf("%d records, want 2", got)
	}
	if got := recordByKid(t, store, old.PublicID).Phase; got != PhaseActive {
		t.Fatalf("the unreadable key is %s, want active", got)
	}
	if !publishes(m, old.PublicID) || !publishes(m, kid) {
		t.Fatal("the key set does not carry both keys")
	}
}

func TestUnusableCandidateIsLeftToItsOwner(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	owner := newDefaultsManager(store, clock, ring(1))
	other := newDefaultsManager(store, clock, ring(2))
	signingKid(t, owner)
	clock.advance(2 * time.Hour)
	signingKid(t, other)

	// Run both until the owner has created its next key.
	var candidate string
	for candidate == "" {
		clock.advance(time.Hour)
		signingKid(t, owner)
		signingKid(t, other)
		for _, r := range allRecords(t, store) {
			if r.Phase == PhaseCandidate {
				candidate = r.PublicID
			}
		}
	}
	created := store.created()

	// The owner is idle while the other group carries on, creating and
	// activating a newer key of its own.
	if failures := callEvery(other, clock, time.Hour, 3*day); failures != 0 {
		t.Fatalf("the other group failed to sign %d times", failures)
	}
	if got := recordByKid(t, store, candidate).Phase; got != PhaseCandidate {
		t.Fatalf("the candidate is %s while its owner is idle, want candidate", got)
	}
	created = store.created() - created
	newer := false
	for _, r := range allRecords(t, store) {
		newer = newer || r.Phase == PhaseActive && r.CreatedAt.After(recordByKid(t, store, candidate).CreatedAt)
	}
	if !newer {
		t.Fatal("the other group has not activated a newer key; the test proves nothing")
	}
	if got := signingKid(t, owner); got != candidate {
		t.Fatal("the owner did not use its candidate")
	}
	if created > 1 {
		t.Fatalf("%d keys created meanwhile, want at most the other group's one", created)
	}
}

func TestExpiredUnreadableKeyIsRetainedThenRetired(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	old := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-89 * day)
		r.NotAfter = clock.Now().Add(day)
	})
	m := newDefaultsManager(store, clock, ring(2))
	signingKid(t, m)
	clock.advance(day + 6*time.Minute)
	signingKid(t, m)
	if got := recordByKid(t, store, old.PublicID).Phase; got != PhaseRetained {
		t.Fatalf("phase after expiry = %s, want retained", got)
	}
	if !publishes(m, old.PublicID) {
		t.Fatal("the retained key is not published")
	}
	clock.advance(14*day + 12*time.Minute)
	signingKid(t, m)
	if got := recordByKid(t, store, old.PublicID).Phase; got != PhaseRetired {
		t.Fatalf("phase after the retention period = %s, want retired", got)
	}
	clock.advance(6 * time.Minute)
	if publishes(m, old.PublicID) {
		t.Fatal("the retired key is still published")
	}
}

func TestNarrowedAlgorithmsTakeEffectAtOnce(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	before := defaultsConfig()
	before.AllowedAlgorithms, before.DefaultAlgorithm = []string{AlgES384}, AlgES384
	old := signingKid(t, NewManager(before, store, ring(1), clock, rand.Reader, quietLogger()))

	clock.advance(day)
	m := newDefaultsManager(store, clock, ring(1))
	signing, err := m.SigningCandidates(context.Background())
	if err != nil {
		t.Fatalf("signing candidates: %v", err)
	}
	for _, c := range signing {
		if c.Credential.Algorithm != AlgES256 {
			t.Fatalf("signs with %s, which is no longer allowed", c.Credential.Algorithm)
		}
	}
	if !publishes(m, old) {
		t.Fatal("the key of the former algorithm is no longer published")
	}
}

func TestTruncatingProtectorCreatesNoRecord(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	provider := ring(1)
	provider.limit = 60
	m := newDefaultsManager(store, clock, provider)
	for i := 0; i < 120; i++ {
		if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrProtectorUnavailable) {
			t.Fatalf("attempt %d: error = %v, want ErrProtectorUnavailable", i, err)
		}
		m.settle()
		clock.advance(30 * time.Second)
	}
	if got := store.created(); got != 0 {
		t.Fatalf("%d records written, want none", got)
	}
}

func TestStoreThatLosesThePrivateKey(t *testing.T) {
	t.Parallel()

	t.Run("one process", func(t *testing.T) {
		t.Parallel()
		clock := newFakeClock()
		store := newSimStore(clock)
		store.dropPrivate = true
		logs := &logRecorder{}
		m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
		if failures := callEvery(m, clock, 30*time.Second, time.Hour); failures != 120 {
			t.Fatalf("%d of 120 calls failed, want all", failures)
		}
		if got := store.created(); got != 1 {
			t.Fatalf("%d records after an hour, want 1", got)
		}
		if got := logs.count(slog.LevelError, "reason"); got != 1 {
			t.Fatalf("%d errors about the unusable new key, want 1", got)
		}
	})

	t.Run("restarted every minute", func(t *testing.T) {
		t.Parallel()
		clock := newFakeClock()
		store := newSimStore(clock)
		store.dropPrivate = true
		logs := &logRecorder{}
		for i := 0; i < 1000; i++ {
			m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
			_, _ = m.SigningCandidates(context.Background())
			m.settle()
			clock.advance(time.Minute)
		}
		if got := store.created(); got != 25 {
			t.Fatalf("%d records after 1000 restarts, want 25", got)
		}
		held := false
		for _, e := range logs.all() {
			_, unexpired := e.attrs["unexpired"]
			_, retryAt := e.attrs["retryAt"]
			held = held || e.level == slog.LevelError && unexpired && retryAt
		}
		if !held {
			t.Fatal("no error names the time of the next attempt")
		}
		// The column is kept from now on; the records already written stay
		// unusable.
		for _, r := range allRecords(t, store) {
			hostUpdate(t, store, r.PublicID, func(r *Record) { r.ProtectedPrivateMaterial = nil })
		}
		store.setDropPrivate(false)
		limit := currentWait(t, store, clock.Now()) + 2*time.Minute
		recoverWithin(t, newDefaultsManager(store, clock, ring(1)), clock, limit)
	})
}

func TestStoreThatHidesEveryRecord(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	store.hidden = true
	m := newDefaultsManager(store, clock, ring(1))
	callEvery(m, clock, 30*time.Second, time.Hour)
	if got := store.created(); got != 1 {
		t.Fatalf("%d records after an hour, want 1", got)
	}
	if testing.Short() {
		return
	}
	callEvery(m, clock, 5*time.Minute, 90*day-time.Hour)
	if got := store.created(); got != 12 {
		t.Fatalf("%d records after 90 days, want 12", got)
	}
}

func TestRotationStopsAtTheRecordLimit(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		foreign int
		rotates bool
	}{
		"47 unexpired records": {foreign: 46, rotates: true},
		"48 unexpired records": {foreign: 47, rotates: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			for i := 0; i < tc.foreign; i++ {
				seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
					r.CreatedAt = clock.Now().Add(-time.Hour)
					r.NotAfter = clock.Now().Add(300 * day)
				})
			}
			own := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-80 * day)
				r.NotBefore = r.CreatedAt
				r.NotAfter = clock.Now().Add(12 * time.Hour)
			})
			logs := &logRecorder{}
			m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
			before := store.created()
			if got := signingKid(t, m); got != own.PublicID {
				t.Fatal("does not sign with its own key")
			}
			want := 0
			if tc.rotates {
				want = 1
			}
			if got := store.created() - before; got != want {
				t.Fatalf("%d keys created, want %d", got, want)
			}
			if tc.rotates {
				return
			}
			if logs.count(slog.LevelError, "unexpired") == 0 {
				t.Fatal("no error about the held back rotation")
			}
			if failures := callEvery(m, clock, time.Hour, 12*time.Hour); failures != 0 {
				t.Fatalf("signing failed %d times before its key expired", failures)
			}
			if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrNoSigningKey) {
				t.Fatalf("error after the key expired = %v, want ErrNoSigningKey", err)
			}
			if got := store.created(); got != before {
				t.Fatalf("%d keys created at the limit", got-before)
			}
		})
	}
}

// gateStore holds the first List of each instance until all have read.
type gateStore struct {
	RecordStore
	gate *readGate
}

type readGate struct {
	mu   sync.Mutex
	wg   *sync.WaitGroup
	seen map[*gateStore]bool
}

func (g *readGate) arm(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wg = &sync.WaitGroup{}
	g.wg.Add(n)
	g.seen = map[*gateStore]bool{}
}

func (s *gateStore) List(ctx context.Context) ([]*Record, error) {
	records, err := s.RecordStore.List(ctx)
	s.gate.mu.Lock()
	first := !s.gate.seen[s]
	s.gate.seen[s] = true
	wg := s.gate.wg
	s.gate.mu.Unlock()
	if first {
		wg.Done()
		wg.Wait()
	}
	return records, err
}

func TestSimultaneousCreationConverges(t *testing.T) {
	t.Parallel()

	for name, foreign := range map[string]int{"empty store": 0, "sixteen unusable records": 16} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const instances = 8
			clock := newFakeClock()
			store := newSimStore(clock)
			for i := 0; i < foreign; i++ {
				seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
					r.CreatedAt = clock.Now().Add(-time.Hour)
					r.NotAfter = clock.Now().Add(200 * day)
				})
			}
			gate := &readGate{}
			var managers []*Manager
			for i := 0; i < instances; i++ {
				managers = append(managers, newDefaultsManager(&gateStore{RecordStore: store, gate: gate}, clock, ring(1)))
			}
			round := func() {
				gate.arm(instances)
				var wg sync.WaitGroup
				for _, m := range managers {
					wg.Go(func() {
						_, _ = m.SigningCandidates(context.Background())
						m.settle()
					})
				}
				wg.Wait()
			}
			agree := func(stage string) string {
				chosen := map[string]bool{}
				for _, m := range managers {
					chosen[signingKid(t, m)] = true
				}
				if len(chosen) != 1 {
					t.Fatalf("%s: the instances sign with %d different keys, want 1", stage, len(chosen))
				}
				for kid := range chosen {
					for _, m := range managers {
						if !publishes(m, kid) {
							t.Fatalf("%s: an instance does not publish the key in use", stage)
						}
					}
					return kid
				}
				return ""
			}

			round()
			if got := store.created() - foreign; got > instances {
				t.Fatalf("%d keys created, want at most %d", got, instances)
			}
			clock.advance(6 * time.Minute)
			round()
			first := agree("after the first keys")

			// The rotation: all instances read the same records again.
			created := store.created()
			clock.advance(89 * day)
			round()
			if got := store.created() - created; got < 1 || got > instances {
				t.Fatalf("rotation created %d keys, want 1 to %d", got, instances)
			}
			clock.advance(day + time.Minute)
			round()
			clock.advance(6 * time.Minute)
			round()
			if agree("after the rotation") == first {
				t.Fatal("the rotation did not take effect")
			}
		})
	}
}

// interceptStore runs a hook before the next Update.
type interceptStore struct {
	RecordStore
	mu           sync.Mutex
	beforeUpdate func()
}

func (s *interceptStore) Update(ctx context.Context, r *Record, v uint64) error {
	s.mu.Lock()
	hook := s.beforeUpdate
	s.beforeUpdate = nil
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return s.RecordStore.Update(ctx, r, v)
}

func TestLateWriteDoesNotOverwriteAReplacement(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	shared := NewMemoryRecordStore()
	seedRecord(t, shared, ring(1), AlgES256, func(r *Record) {
		r.Phase = PhaseCandidate
		r.CreatedAt = clock.Now().Add(-2 * day)
		r.NotBefore = clock.Now().Add(-day)
		r.NotAfter = clock.Now().Add(89 * day)
	})
	var replacement *Record
	slow := &interceptStore{RecordStore: shared}
	slow.beforeUpdate = func() {
		for _, r := range allRecords(t, shared) {
			if err := shared.Delete(context.Background(), r.Handle); err != nil {
				t.Errorf("delete: %v", err)
			}
		}
		kid := signingKid(t, newDefaultsManager(shared, clock, ring(1)))
		replacement = recordByKid(t, shared, kid)
	}
	kid := signingKid(t, newDefaultsManager(slow, clock, ring(1)))
	if replacement == nil {
		t.Fatal("the late write never happened")
	}
	got := recordByKid(t, shared, replacement.PublicID)
	if got.Handle != replacement.Handle || got.Phase != PhaseActive || string(got.PublicMaterial) != string(replacement.PublicMaterial) {
		t.Fatal("the replacement was overwritten")
	}
	if kid != replacement.PublicID {
		t.Fatal("the slow instance does not use the replacement")
	}
}

func TestRecordsDeletedByTheHostStayDeleted(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	m := newDefaultsManager(store, clock, ring(1))
	first := signingKid(t, m)
	if err := store.Delete(context.Background(), recordByKid(t, store, first).Handle); err != nil {
		t.Fatal(err)
	}
	// Still within the time for which the manager remembers its own writes.
	clock.advance(time.Minute)
	m.invalidateCache()
	if got := signingKid(t, m); got == first {
		t.Fatal("signs with a key the host deleted")
	}
	if publishes(m, first) {
		t.Fatal("publishes a key the host deleted")
	}
}

func TestAutoCreateOffStillRotates(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	first := signingKid(t, newDefaultsManager(store, clock, ring(1)))
	cfg := defaultsConfig()
	cfg.AutoCreate = false
	m := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger())
	if failures := callEvery(m, clock, time.Hour, 95*day); failures != 0 {
		t.Fatalf("signing failed %d times", failures)
	}
	if signingKid(t, m) == first {
		t.Fatal("no rotation happened")
	}
}

func TestRetiredKeyStopsSigning(t *testing.T) {
	t.Parallel()

	cfg := defaultsConfig()
	cfg.AutoCreate = false
	t.Run("no successor", func(t *testing.T) {
		t.Parallel()
		clock := newFakeClock()
		store := NewMemoryRecordStore()
		key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-2 * day)
			r.NotAfter = clock.Now().Add(80 * day)
		})
		m := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger())
		signingKid(t, m)
		hostUpdate(t, store, key.PublicID, func(r *Record) { r.Phase = PhaseRetired })
		clock.advance(6 * time.Minute)
		if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrNoSigningKey) {
			t.Fatalf("error = %v, want ErrNoSigningKey", err)
		}
		m.settle()
		if publishes(m, key.PublicID) {
			t.Fatal("the retired key is still published")
		}
	})
	t.Run("a candidate takes over", func(t *testing.T) {
		t.Parallel()
		clock := newFakeClock()
		store := NewMemoryRecordStore()
		key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-2 * day)
			r.NotAfter = clock.Now().Add(80 * day)
		})
		next := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.Phase = PhaseCandidate
			r.CreatedAt = clock.Now()
			r.NotBefore = clock.Now().Add(day)
			r.NotAfter = clock.Now().Add(91 * day)
		})
		m := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger())
		signingKid(t, m)
		hostUpdate(t, store, key.PublicID, func(r *Record) { r.Phase = PhaseRetired })
		clock.advance(6 * time.Minute)
		if got := signingKid(t, m); got != next.PublicID {
			t.Fatal("the candidate was not put to use")
		}
	})
}

func TestExpiredKeyStopsSigning(t *testing.T) {
	t.Parallel()

	for name, gap := range map[string]time.Duration{
		"after an idle period":   2 * day,
		"within the cached time": 2 * time.Minute,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := NewMemoryRecordStore()
			// No room for a rotation, so the key has no successor.
			for i := 0; i < 47; i++ {
				seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
					r.CreatedAt = clock.Now()
					r.NotAfter = clock.Now().Add(90 * day)
				})
			}
			key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-89 * day)
				r.NotAfter = clock.Now().Add(gap - time.Minute)
			})
			cfg := defaultsConfig()
			cfg.AutoCreate = false
			m := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger())
			if got := signingKid(t, m); got != key.PublicID {
				t.Fatal("does not sign with its key")
			}
			clock.advance(gap)
			if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrNoSigningKey) {
				t.Fatalf("error after expiry = %v, want ErrNoSigningKey", err)
			}
			m.settle()
			if !publishes(m, key.PublicID) {
				t.Fatal("the expired key is no longer published")
			}
		})
	}
}

func TestColdStartUsesTheUnripeCandidate(t *testing.T) {
	t.Parallel()

	for name, lead := range map[string]time.Duration{
		"created with the present lead time": day,
		"created with a short lead time":     5 * time.Minute,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-90 * day)
				r.NotAfter = clock.Now().Add(-time.Minute)
			})
			next := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.Phase = PhaseCandidate
				r.CreatedAt = clock.Now().Add(-2 * time.Minute)
				r.NotBefore = r.CreatedAt.Add(lead)
				r.NotAfter = r.NotBefore.Add(90 * day)
			})
			before := store.created()
			logs := &logRecorder{}
			m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
			if got := signingKid(t, m); got != next.PublicID {
				t.Fatal("the candidate was not put to use")
			}
			if got := store.created() - before; got != 0 {
				t.Fatalf("%d keys created, want none", got)
			}
			if logs.count(slog.LevelWarn, "publishedFor") != 1 {
				t.Fatal("no warning about the early activation")
			}
		})
	}
}

func TestEnabledKeysWerePublishedForTheLeadTime(t *testing.T) {
	t.Parallel()

	for _, gap := range []time.Duration{time.Minute, 3 * time.Minute, 4 * time.Minute, 7 * time.Minute, time.Hour} {
		t.Run(gap.String(), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			m := newDefaultsManager(store, clock, ring(1))
			first := signingKid(t, m)
			clock.advance(88 * day)
			switched := false
			for end := clock.Now().Add(3 * day); clock.Now().Before(end); clock.advance(gap) {
				kid := signingKid(t, m)
				if kid == first || switched {
					continue
				}
				switched = true
				// The default lead time is 24 hours.
				if published := clock.Now().Sub(recordByKid(t, store, kid).CreatedAt); published < day {
					t.Fatalf("the new key signs after %v of publication, want at least 24h", published)
				}
			}
			if !switched {
				t.Fatal("no rotation happened")
			}
			if got := store.created(); got != 2 {
				t.Fatalf("%d keys created, want 2", got)
			}
		})
	}
}

func TestKeyOfAFasterClockIsPublishedAndUsed(t *testing.T) {
	t.Parallel()

	for _, ahead := range []time.Duration{7 * time.Minute, time.Hour} {
		t.Run(ahead.String(), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			slowView := &instanceStore{RecordStore: store}
			fast := newDefaultsManager(store, skewedClock{clock, ahead}, ring(1))
			slow := newDefaultsManager(slowView, clock, ring(1))
			first := signingKid(t, fast)
			signingKid(t, slow)
			clock.advance(88 * day)
			switched := false
			for end := clock.Now().Add(3 * day); clock.Now().Before(end); clock.advance(time.Minute) {
				kid := signingKid(t, fast)
				switched = switched || kid != first
				if !publishes(slow, kid) {
					t.Fatalf("the slower instance does not publish the key in use %v before the end", end.Sub(clock.Now()))
				}
				if other := signingKid(t, slow); !publishes(fast, other) {
					t.Fatal("the faster instance does not publish the key in use")
				}
			}
			if !switched {
				t.Fatal("no rotation happened")
			}
			if slowView.bootstraps != 0 || store.created() > 3 {
				t.Fatalf("%d keys created, %d of them by the slower instance for want of one", store.created(), slowView.bootstraps)
			}
		})
	}
}

func TestDamagedPublicKeyOnlyAffectsItself(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	damaged := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-time.Hour)
		r.NotAfter = clock.Now().Add(80 * day)
		r.PublicMaterial = []byte("damaged")
	})
	healthy := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-2 * day)
		r.NotAfter = clock.Now().Add(80 * day)
	})
	logs := &logRecorder{}
	m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
	if got := signingKid(t, m); got != healthy.PublicID {
		t.Fatal("does not sign with the healthy key")
	}
	if !publishes(m, healthy.PublicID) || publishes(m, damaged.PublicID) {
		t.Fatal("the key set does not consist of the healthy key")
	}
	if logs.count(slog.LevelWarn, "kid") == 0 {
		t.Fatal("no warning about the damaged key")
	}
	if got := len(allRecords(t, store)); got != 2 {
		t.Fatalf("%d records, want 2", got)
	}
}

func TestRotationInheritsThePriority(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	m := newDefaultsManager(store, clock, ring(1))
	first := signingKid(t, m)
	hostUpdate(t, store, first, func(r *Record) { r.Priority = 5 })
	clock.advance(89 * day)
	if got := signingKid(t, m); got != first {
		t.Fatal("switched before the new key was published long enough")
	}
	clock.advance(day - time.Minute)
	second := signingKid(t, m)
	if second == first {
		clock.advance(2 * time.Minute)
		second = signingKid(t, m)
	}
	if second == first {
		t.Fatal("the new key is never used")
	}
	if got := recordByKid(t, store, second).Priority; got != 5 {
		t.Fatalf("priority of the new key = %d, want 5", got)
	}
}

func TestCandidatesCreatedAtTheSameTime(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	lowest := ""
	for i := 0; i < 6; i++ {
		r := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.Phase = PhaseCandidate
			r.CreatedAt = clock.Now()
			r.NotBefore = clock.Now().Add(-5 * time.Minute)
			r.NotAfter = clock.Now().Add(90 * day)
		})
		if lowest == "" || r.PublicID < lowest {
			lowest = r.PublicID
		}
	}
	for i := 0; i < 8; i++ {
		if got := signingKid(t, newDefaultsManager(store, clock, ring(1))); got != lowest {
			t.Fatalf("instance %d signs with %s, want the first key id %s", i, got, lowest)
		}
	}
}

// failingProtection recovers nothing while broken.
type failingProtection struct {
	keyring
	mu     sync.Mutex
	broken bool
}

func (p *failingProtection) Create(string) dp.DataProtector { return p }

func (p *failingProtection) Unprotect(data []byte) ([]byte, error) {
	p.mu.Lock()
	broken := p.broken
	p.mu.Unlock()
	if broken {
		return nil, errors.New("temporarily unavailable")
	}
	return p.keyring.Unprotect(data)
}

func (p *failingProtection) set(broken bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken = broken
}

func TestProtectionOutageKeepsTheKeyInMemory(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	provider := &failingProtection{keyring: ring(1)}
	m := NewManager(defaultsConfig(), store, provider, clock, rand.Reader, quietLogger())
	kid := signingKid(t, m)
	provider.set(true)
	for i := 0; i < 5; i++ {
		clock.advance(6 * time.Minute)
		if got := signingKid(t, m); got != kid {
			t.Fatal("a protection outage changed the key")
		}
	}
	if got := store.created(); got != 1 {
		t.Fatalf("%d keys created, want 1", got)
	}
}

func TestSurplusActiveKeysStayActive(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	var kids []string
	for i := 1; i <= 3; i++ {
		kids = append(kids, seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-time.Duration(10*i) * day)
			r.NotAfter = r.CreatedAt.Add(90 * day)
		}).PublicID)
	}
	m := newDefaultsManager(store, clock, ring(1))
	if got := signingKid(t, m); got != kids[0] {
		t.Fatal("does not sign with the newest key")
	}
	if got := countPhase(t, store, PhaseActive); got != 3 {
		t.Fatalf("%d active records, want 3", got)
	}
	cfg := defaultsConfig()
	cfg.AllowMultipleActive = true
	signing, err := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger()).SigningCandidates(context.Background())
	if err != nil || len(signing) != 3 {
		t.Fatalf("with multiple active keys allowed: %d candidates, %v; want 3", len(signing), err)
	}
}

func TestKeyWithoutExpiryIsNotRotated(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) { r.CreatedAt = clock.Now() })
	m := newDefaultsManager(store, clock, ring(1))
	for i := 0; i < 10; i++ {
		if got := signingKid(t, m); got != key.PublicID {
			t.Fatal("switched away from a key that does not expire")
		}
		clock.advance(100 * day)
	}
	if got := store.created(); got != 1 {
		t.Fatalf("%d records, want 1", got)
	}
}

func TestLogsCarryNoHandles(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	logs := &logRecorder{}
	m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
	callEvery(m, clock, 6*time.Hour, 200*day)
	text := logs.text()
	records := allRecords(t, store)
	if len(records) < 3 || text == "" {
		t.Fatalf("%d records and %d bytes of log, want a few rotations", len(records), len(text))
	}
	for _, r := range records {
		if strings.Contains(text, r.Handle) {
			t.Fatal("the log carries a record handle")
		}
		if !strings.Contains(text, r.PublicID) {
			t.Fatalf("no log record names key %s", r.PublicID)
		}
	}
}

// TestOneUnripeCandidateIsEnough covers settings and records for which a
// candidate is itself close to its end while it is still unripe.
func TestOneUnripeCandidateIsEnough(t *testing.T) {
	t.Parallel()

	t.Run("short-lived candidate of the host", func(t *testing.T) {
		inKeyBubble(t, func(t *testing.T) {
			clock := newFakeClock()
			store := newSimStore(clock)
			seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-89 * day)
				r.NotAfter = clock.Now().Add(12 * time.Hour)
			})
			seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.Phase = PhaseCandidate
				r.CreatedAt = clock.Now()
				r.NotBefore = clock.Now().Add(day)
				r.NotAfter = clock.Now().Add(day)
			})
			before := store.created()
			if failures := callEvery(newDefaultsManager(store, clock, ring(1)), clock, 5*time.Minute, 3*day); failures != 0 {
				t.Fatalf("signing failed %d times", failures)
			}
			if got := store.created() - before; got != 1 {
				t.Fatalf("%d keys created, want 1", got)
			}
		})
	})

	for name, tc := range map[string]struct {
		rotation, cache, skew time.Duration
		most                  int
	}{
		"clock skew close to the rotation interval": {rotation: time.Hour, cache: 5 * time.Minute, skew: 55 * time.Minute, most: 50},
		"cache time close to the rotation interval": {rotation: 2 * time.Hour, cache: time.Hour, skew: 5 * time.Minute, most: 35},
	} {
		t.Run(name, func(t *testing.T) {
			inKeyBubble(t, func(t *testing.T) {
				clock := newFakeClock()
				store := newSimStore(clock)
				cfg := defaultsConfig()
				cfg.RotationInterval, cfg.CacheTTL, cfg.ClockSkew = tc.rotation, tc.cache, tc.skew
				m := NewManager(cfg, store, ring(1), clock, rand.Reader, quietLogger())
				if failures := callEvery(m, clock, 5*time.Minute, 2*day); failures != 0 {
					t.Fatalf("signing failed %d times", failures)
				}
				if got := store.created(); got > tc.most {
					t.Fatalf("%d keys created in two days, want at most %d", got, tc.most)
				}
			})
		})
	}
}

// TestCandidatesOfOthersDoNotHoldBackRotation keeps candidates around that the
// instance cannot use: it still creates its own successor in time.
func TestCandidatesOfOthersDoNotHoldBackRotation(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	view := &instanceStore{RecordStore: store}
	m := newDefaultsManager(view, clock, ring(1))
	first := signingKid(t, m)
	clock.advance(88 * day)
	for _, alg := range []string{AlgES256, AlgES384} {
		provider := ring(9)
		if alg == AlgES384 {
			provider = ring(1)
		}
		seedRecord(t, store, provider, alg, func(r *Record) {
			r.Phase = PhaseCandidate
			r.CreatedAt = clock.Now()
			r.NotBefore = clock.Now().Add(day)
			r.NotAfter = clock.Now().Add(200 * day)
		})
	}
	if failures := callEvery(m, clock, 10*time.Minute, 4*day); failures != 0 {
		t.Fatalf("signing failed %d times", failures)
	}
	if signingKid(t, m) == first {
		t.Fatal("no rotation happened")
	}
	if view.creates != 2 || view.bootstraps != 1 {
		t.Fatalf("%d keys created, %d without a publication period; want 2 and 1", view.creates, view.bootstraps)
	}
}

func TestActiveKeyWrittenByTheHostWaitsForItsPublication(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	m := newDefaultsManager(store, clock, ring(1))
	old := signingKid(t, m)
	clock.advance(2 * day)
	next := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.Priority = 10
		r.CreatedAt = clock.Now()
		r.NotBefore = clock.Now()
		r.NotAfter = clock.Now().Add(90 * day)
	})
	clock.advance(6 * time.Minute)
	if got := signingKid(t, m); got != old {
		t.Fatal("signs with the new key before it was published long enough")
	}
	hostUpdate(t, store, old, func(r *Record) { r.Phase = PhaseRetired })
	clock.advance(6 * time.Minute)
	if got := signingKid(t, m); got != next.PublicID {
		t.Fatal("does not switch at once when the old key was withdrawn")
	}
}

// createHookStore runs a hook before the next Create.
type createHookStore struct {
	RecordStore
	mu   sync.Mutex
	hook func()
}

func (s *createHookStore) setHook(hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook = hook
}

func (s *createHookStore) Create(ctx context.Context, r *Record) error {
	s.mu.Lock()
	hook := s.hook
	s.hook = nil
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return s.RecordStore.Create(ctx, r)
}

// TestLaterOfTwoNewKeysIsRetired lets another instance create a key between the
// reading and the writing of this one.
func TestLaterOfTwoNewKeysIsRetired(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	hooked := &createHookStore{RecordStore: store}
	faster := newDefaultsManager(store, clock, ring(1))
	slower := newDefaultsManager(hooked, skewedClock{clock, time.Second}, ring(1))
	race := func(wantCreated, wantRetired int) string {
		t.Helper()
		kid := ""
		hooked.setHook(func() { kid = signingKid(t, faster) })
		if got := signingKid(t, slower); got != kid {
			t.Fatal("the instances sign with different keys")
		}
		if got := store.created(); got != wantCreated {
			t.Fatalf("%d keys created, want %d", got, wantCreated)
		}
		if got := countPhase(t, store, PhaseRetired); got != wantRetired {
			t.Fatalf("%d keys retired, want %d", got, wantRetired)
		}
		return kid
	}
	race(2, 1)
	clock.advance(89 * day)
	race(4, 2)
	if got := countPhase(t, store, PhaseCandidate); got != 1 {
		t.Fatalf("%d candidates after the rotation, want 1", got)
	}
}

func TestRecordFromTheFutureDoesNotHoldBackTheFirstKey(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	for i := 0; i < 16; i++ {
		seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-time.Hour)
			if i == 0 {
				r.CreatedAt = clock.Now().Add(30 * day)
			}
			r.NotAfter = clock.Now().Add(80 * day)
		})
	}
	signingKid(t, newDefaultsManager(store, clock, ring(1)))
}

func TestOldestKeySignsWhileNoneIsRipe(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := NewMemoryRecordStore()
	var oldest string
	for i := 3; i > 0; i-- {
		r := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-time.Duration(i) * time.Hour)
			r.NotBefore = r.CreatedAt
			r.NotAfter = r.CreatedAt.Add(90 * day)
		})
		if oldest == "" {
			oldest = r.PublicID
		}
	}
	if got := signingKid(t, newDefaultsManager(store, clock, ring(1))); got != oldest {
		t.Fatal("does not sign with the oldest key")
	}
}

func TestHeldBackCreationIsLoggedHourly(t *testing.T) {
	t.Parallel()

	setup := func(foreign int) (*fakeClock, *simStore, *logRecorder, *Manager) {
		clock := newFakeClock()
		store := newSimStore(clock)
		for i := 0; i < foreign; i++ {
			seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now()
				r.NotAfter = clock.Now().Add(80 * day)
			})
		}
		logs := &logRecorder{}
		return clock, store, logs, NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
	}

	t.Run("interval", func(t *testing.T) {
		t.Parallel()
		clock, store, logs, m := setup(28)
		callEvery(m, clock, 30*time.Second, 10*time.Hour-30*time.Minute)
		if held, missing := logs.count(slog.LevelError, "retryAt"), logs.count(slog.LevelError, "autoCreate"); held != 10 || missing != 10 {
			t.Fatalf("%d and %d errors in ten hours, want 10 each", held, missing)
		}
		// One more record changes the wait, which is logged at once.
		seedRecord(t, store, ring(9), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now()
			r.NotAfter = clock.Now().Add(80 * day)
		})
		callEvery(m, clock, 30*time.Second, time.Minute)
		if held := logs.count(slog.LevelError, "retryAt"); held != 11 {
			t.Fatalf("%d errors after the wait changed, want 11", held)
		}
	})
	t.Run("record limit", func(t *testing.T) {
		t.Parallel()
		clock, store, logs, m := setup(47)
		seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-80 * day)
			r.NotAfter = clock.Now().Add(20 * time.Hour)
		})
		if failures := callEvery(m, clock, 5*time.Minute, 10*time.Hour); failures != 0 {
			t.Fatalf("signing failed %d times", failures)
		}
		if held := logs.count(slog.LevelError, "unexpired"); held != 10 {
			t.Fatalf("%d errors in ten hours, want 10", held)
		}
	})
	t.Run("lost again after a recovery", func(t *testing.T) {
		t.Parallel()
		clock, store, logs, m := setup(0)
		cfg := defaultsConfig()
		cfg.AutoCreate = false
		m = NewManager(cfg, store, ring(1), clock, rand.Reader, logs.logger())
		for i := 1; i <= 3; i++ {
			callEvery(m, clock, 30*time.Second, 5*time.Minute)
			if got := logs.count(slog.LevelError, "autoCreate"); got != i {
				t.Fatalf("%d errors after signing was lost %d times", got, i)
			}
			key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
				r.CreatedAt = clock.Now()
				r.NotAfter = clock.Now().Add(80 * day)
			})
			clock.advance(time.Minute)
			signingKid(t, m)
			hostUpdate(t, store, key.PublicID, func(r *Record) { r.Phase = PhaseRetired })
			clock.advance(5 * time.Minute)
		}
	})
}

// switchedKeyring is a protection provider that can stop returning what it
// protected.
type switchedKeyring struct {
	keyring
	broken *atomic.Bool
}

func (k switchedKeyring) Create(string) dp.DataProtector { return k }

func (k switchedKeyring) Unprotect(data []byte) ([]byte, error) {
	if k.broken.Load() {
		return nil, errors.New("unavailable")
	}
	return k.keyring.Unprotect(data)
}

// switchedEntropy is a random source that can fail.
type switchedEntropy struct{ broken atomic.Bool }

func (e *switchedEntropy) Read(b []byte) (int, error) {
	if e.broken.Load() {
		return 0, errors.New("unavailable")
	}
	return rand.Read(b)
}

func TestFailedKeyCreationIsLoggedHourly(t *testing.T) {
	t.Parallel()

	failures := func(logs *logRecorder) int {
		n := 0
		for _, e := range logs.all() {
			if e.message == "a signing key could not be created" {
				n++
			}
		}
		return n
	}

	t.Run("without a key", func(t *testing.T) {
		t.Parallel()
		clock, store, logs := newFakeClock(), NewMemoryRecordStore(), &logRecorder{}
		provider, entropy := switchedKeyring{ring(1), &atomic.Bool{}}, &switchedEntropy{}
		provider.broken.Store(true)
		m := NewManager(defaultsConfig(), store, provider, clock, entropy, logs.logger())
		callEvery(m, clock, 30*time.Second, 10*time.Hour-30*time.Minute)
		if got := failures(logs); got != 10 {
			t.Fatalf("%d warnings in ten hours, want 10", got)
		}

		// Another reason is logged at once.
		entropy.broken.Store(true)
		callEvery(m, clock, 30*time.Second, 5*time.Minute)
		if got := failures(logs); got != 11 {
			t.Fatalf("%d warnings after the reason changed, want 11", got)
		}

		// So is a failure that follows a recovery.
		provider.broken.Store(false)
		entropy.broken.Store(false)
		clock.advance(time.Minute)
		kid := signingKid(t, m)
		m.settle()
		hostUpdate(t, store, kid, func(r *Record) { r.Phase = PhaseRetired })
		entropy.broken.Store(true)
		clock.advance(6 * time.Minute)
		callEvery(m, clock, 30*time.Second, 5*time.Minute)
		if got := failures(logs); got != 12 {
			t.Fatalf("%d warnings after a recovery, want 12", got)
		}
	})
	t.Run("while rotation is due", func(t *testing.T) {
		t.Parallel()
		clock, store, logs := newFakeClock(), NewMemoryRecordStore(), &logRecorder{}
		entropy := &switchedEntropy{}
		entropy.broken.Store(true)
		seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
			r.CreatedAt = clock.Now().Add(-80 * day)
			r.NotAfter = clock.Now().Add(20 * time.Hour)
		})
		m := NewManager(defaultsConfig(), store, ring(1), clock, entropy, logs.logger())
		if failed := callEvery(m, clock, 5*time.Minute, 10*time.Hour); failed != 0 {
			t.Fatalf("signing failed %d times", failed)
		}
		if got := failures(logs); got != 10 {
			t.Fatalf("%d warnings in ten hours, want 10", got)
		}
	})
}

// brokenEntropy fails with a text that must not be repeated.
type brokenEntropy struct{}

func (brokenEntropy) Read([]byte) (int, error) { return 0, errors.New("entropy detail") }

func TestFailedKeyCreationNamesTheReason(t *testing.T) {
	t.Parallel()

	truncating := ring(1)
	truncating.limit = 60
	reasons := map[string]bool{}
	for name, tc := range map[string]struct {
		provider keyring
		entropy  Entropy
	}{
		"provider":      {provider: truncating, entropy: rand.Reader},
		"random source": {provider: ring(1), entropy: brokenEntropy{}},
	} {
		logs := &logRecorder{}
		m := NewManager(defaultsConfig(), NewMemoryRecordStore(), tc.provider, newFakeClock(), tc.entropy, logs.logger())
		_, err := m.SigningCandidates(context.Background())
		m.settle()
		if !errors.Is(err, ErrNoSigningKey) {
			t.Fatalf("%s: error = %v, want ErrNoSigningKey", name, err)
		}
		if strings.Contains(err.Error()+logs.text(), "entropy detail") {
			t.Fatalf("%s: the text of the random source is repeated: %v, %s", name, err, logs.text())
		}
		for _, e := range logs.all() {
			if reason := e.attrs["reason"]; reason != "" {
				reasons[reason] = true
			}
		}
	}
	if len(reasons) != 2 {
		t.Fatalf("reasons in the log = %v, want one for each cause", reasons)
	}
}
