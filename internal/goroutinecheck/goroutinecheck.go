// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package goroutinecheck holds the no-background-goroutines measurement
// shared by the three conformance suite packages (storagetest, sessiontest,
// keymgmttest). Each suite keeps an unexported wrapper that delegates here, so
// the sampling logic, its retry rounds and its self-checks exist exactly once
// and the three suites cannot drift apart.
//
// Derived from: ARCHITECTURE-SPINE.md AD-12 (operational contract — store
// adapters must not spawn background goroutines or timers).
package goroutinecheck

import (
	"runtime"
	"testing"
	"time"
)

// goroutineTolerance absorbs unrelated test-framework parallelism that can
// legitimately appear between the two boundary samples of one
// no-background-activity repetition. noBackgroundGoroutineIterations repeats
// the operation sequence so the growth statistic is the minimum over several
// independent samples: a violating store bumps the count on every repetition
// (its goroutines outlive the sampling span), while a sibling-test burst
// that happens to collide with a single window is excluded by the minimum.
// noBackgroundGoroutineSpacing decorrelates the repetitions from the test
// framework's parallel drain.
//
// noBackgroundGoroutineRounds bounds how many rounds of those repetitions are
// measured. A round is retried only when the previous one exceeded the
// tolerance: in a binary whose sibling suites run in parallel, a sustained
// burst of short-lived sibling goroutines can collide with every repetition
// of one round. The statistic stays the minimum growth over every repetition
// of every round, so a violating store, which bumps the count on every
// repetition, still fails. noBackgroundGoroutineQuiet is the pause before a
// retried round; it must stay longer than the lifetime of the goroutines a
// violating store spawns (50ms in the negative control of
// tests/protocol/operational_contract_flow_test.go), so the exit of the
// previous round's goroutines cannot fall into the next round's sampling
// window and cancel out its growth.
const (
	goroutineTolerance              = 2
	noBackgroundGoroutineIterations = 4
	noBackgroundGoroutineSpacing    = 2 * time.Millisecond
	noBackgroundGoroutineRounds     = 4
	noBackgroundGoroutineQuiet      = 100 * time.Millisecond
)

// AssertNoBackgroundGoroutines asserts that running the representative store
// operations on fresh stores spawns no background goroutines: the count is
// sampled at the operation boundary, immediately before and after each ops
// block. A go statement registers its goroutine synchronously, so a store
// that spawns background work shows the bump in the after sample. Sampling at
// the boundary instead of over a settle window keeps sibling-test activity
// out of the measurement: in a parallel test binary the count is persistently
// elevated by running siblings (observed +39 against a +2 tolerance), while
// the ops block itself takes microseconds. The minimum across the repetitions
// rejects sibling bursts that collide with an individual window. When a whole
// round still exceeds the tolerance, further rounds are measured after a quiet
// pause, up to noBackgroundGoroutineRounds in all; the case passes as soon as
// one round's minimum is within the tolerance, so the passing path costs no
// extra time. The case never waits for the count to fall after the ops block,
// which would let a short-lived violating goroutine through. The case never
// runs t.Parallel() — the measurement must be synchronous. Timer-only
// violations (a goroutine-less timer) are not observable through the count
// and are out of scope for this case.
//
// Derived from: ARCHITECTURE-SPINE.md AD-12 (operational contract — store
// adapters must not spawn background goroutines or timers).
func AssertNoBackgroundGoroutines[T any](t testing.TB, newStore func() T, ops func(T)) {
	t.Helper()
	minGrowth := measureGoroutineGrowth(newStore, ops)
	for round := 1; round < noBackgroundGoroutineRounds && minGrowth > goroutineTolerance; round++ {
		time.Sleep(noBackgroundGoroutineQuiet)
		if growth := measureGoroutineGrowth(newStore, ops); growth < minGrowth {
			minGrowth = growth
		}
	}
	if minGrowth > goroutineTolerance {
		t.Fatalf("goroutine count grew by %d while running store operations (tolerance %d)", minGrowth, goroutineTolerance)
	}
}

// measureGoroutineGrowth runs one round of the no-background-activity
// measurement: noBackgroundGoroutineIterations repetitions of ops on a fresh
// store, noBackgroundGoroutineSpacing apart, each sampled at the operation
// boundary. It returns the minimum growth over the repetitions.
func measureGoroutineGrowth[T any](newStore func() T, ops func(T)) int {
	minGrowth := int(^uint(0) >> 1)
	for i := 0; i < noBackgroundGoroutineIterations; i++ {
		store := newStore()
		atStart := runtime.NumGoroutine()
		ops(store)
		after := runtime.NumGoroutine()
		if growth := after - atStart; growth < minGrowth {
			minGrowth = growth
		}
		if i+1 < noBackgroundGoroutineIterations {
			time.Sleep(noBackgroundGoroutineSpacing)
		}
	}
	return minGrowth
}
