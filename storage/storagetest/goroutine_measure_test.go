// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fatalRecorder stands in for the testing.TB a case reports to and records
// the fatal failure instead of failing the surrounding test, so a check can
// assert that the measurement rejects a violation. runNoBackgroundGoroutinesCase
// calls Fatalf as its last statement, so recording without stopping the
// goroutine is enough.
type fatalRecorder struct {
	testing.TB
	failed  bool
	message string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.failed = true
	r.message = fmt.Sprintf(format, args...)
}

// siblingChurn imitates sibling suites running in parallel in the same
// binary: a background generator keeps creating goroutines, and every flush
// makes the ones created so far exit. Exits happen only in flush, which the
// self-checks call from the store constructor — immediately before the first
// boundary sample of a repetition — so sibling creations land inside the
// sampling windows (the burst that made DW-362/DW-368 flaky) while sibling
// exits are kept out of them in practice, by the wait in flush plus a short
// yield; this is not a guarantee. A sibling exit inside a window would lower
// the measured growth and could hide a violating store; keeping exits out of
// the windows keeps the violating check stable.
type siblingChurn struct {
	mu      sync.Mutex
	release chan struct{}
	batch   *sync.WaitGroup
	stop    chan struct{}
	done    sync.WaitGroup
}

// startSiblingChurn starts the generator; it stops, and its goroutines exit,
// when the test ends.
func startSiblingChurn(t *testing.T) *siblingChurn {
	t.Helper()
	c := &siblingChurn{release: make(chan struct{}), batch: &sync.WaitGroup{}, stop: make(chan struct{})}
	c.done.Add(1)
	go func() {
		defer c.done.Done()
		for {
			select {
			case <-c.stop:
				return
			default:
			}
			c.mu.Lock()
			release, batch := c.release, c.batch
			batch.Add(1)
			c.mu.Unlock()
			go func() {
				defer batch.Done()
				<-release
			}()
			time.Sleep(50 * time.Microsecond)
		}
	}()
	t.Cleanup(func() {
		close(c.stop)
		c.done.Wait()
		c.flush()
	})
	return c
}

// flush makes every churn goroutine created so far exit and waits for them,
// then yields briefly. The wait only guarantees that each goroutine has called
// Done; the yield is a heuristic that in practice lets the last of them leave
// the scheduler before the caller samples the goroutine count.
func (c *siblingChurn) flush() {
	c.mu.Lock()
	release, batch := c.release, c.batch
	c.release, c.batch = make(chan struct{}), &sync.WaitGroup{}
	c.mu.Unlock()
	close(release)
	batch.Wait()
	time.Sleep(200 * time.Microsecond)
}

// measuredStore is the store the self-checks run ops on. It tracks the
// goroutines its violating ops spawn so the test can wait for them to exit:
// otherwise their exit would fall into the sampling windows of the next test
// (or the next -count iteration) and lower the growth it measures.
type measuredStore struct {
	spawned *sync.WaitGroup
}

// violatingOps spawns three goroutines per call that outlive the sampling
// span, as the negative control in tests/protocol does.
func violatingOps(s *measuredStore) { spawnFor(s, 50*time.Millisecond) }

// spawnFor spawns three tracked goroutines on s that live for lifetime.
func spawnFor(s *measuredStore, lifetime time.Duration) {
	for i := 0; i < 3; i++ {
		s.spawned.Add(1)
		go func() {
			defer s.spawned.Done()
			time.Sleep(lifetime)
		}()
	}
}

// measuredStores returns a constructor of stores sharing one tracker, and
// registers a cleanup that waits for every goroutine they spawned.
// When churn is not nil, every constructed store first flushes it.
func measuredStores(t *testing.T, churn *siblingChurn) func() *measuredStore {
	t.Helper()
	var spawned sync.WaitGroup
	t.Cleanup(spawned.Wait)
	return func() *measuredStore {
		if churn != nil {
			churn.flush()
		}
		return &measuredStore{spawned: &spawned}
	}
}

// TestNoBackgroundGoroutinesMeasurementUnderChurn pins the sampling logic of
// runNoBackgroundGoroutinesCase in both directions while sibling-like churn
// runs: a store that spawns nothing passes, and a store that spawns three
// short-lived goroutines on every call is still rejected with the usual
// message.
func TestNoBackgroundGoroutinesMeasurementUnderChurn(t *testing.T) {
	churn := startSiblingChurn(t)

	t.Run("clean store passes", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, measuredStores(t, churn), func(*measuredStore) {})
	})

	t.Run("violating store fails", func(t *testing.T) {
		recorder := &fatalRecorder{TB: t}
		calls := 0
		runNoBackgroundGoroutinesCase(recorder, measuredStores(t, churn), func(s *measuredStore) {
			calls++
			violatingOps(s)
		})
		if !recorder.failed {
			t.Fatal("a store spawning goroutines on every call passed the no-background-goroutines case")
		}
		want := fmt.Sprintf("while running store operations (tolerance %d)", goroutineTolerance)
		if !strings.Contains(recorder.message, want) {
			t.Fatalf("unexpected failure message %q", recorder.message)
		}
		if wantCalls := noBackgroundGoroutineRounds * noBackgroundGoroutineIterations; calls != wantCalls {
			t.Fatalf("ops ran %d times, want exactly %d (every round, no more)", calls, wantCalls)
		}
	})
}

// TestNoBackgroundGoroutinesRetriesCollidedRound: a sibling burst that
// collides with every repetition of the first round (modelled by ops that
// spawn goroutines only during that round) does not fail a clean store,
// because a later round is measured after the quiet pause. The collided
// round's goroutines live 500ms, well beyond round 1, the quiet pause and
// round 2, so they cannot exit mid-round under load and let round 1 pass.
func TestNoBackgroundGoroutinesRetriesCollidedRound(t *testing.T) {
	calls := 0
	ops := func(s *measuredStore) {
		calls++
		if calls <= noBackgroundGoroutineIterations {
			spawnFor(s, 500*time.Millisecond)
		}
	}
	runNoBackgroundGoroutinesCase(t, measuredStores(t, nil), ops)
	if calls <= noBackgroundGoroutineIterations {
		t.Fatalf("ops ran %d times, want a retried round after the first %d", calls, noBackgroundGoroutineIterations)
	}
}
