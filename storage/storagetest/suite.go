// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/goroutinecheck"
	"github.com/gonewx/wicket/storage"
)

// SuiteVersion identifies the contract version this suite verifies. A
// compliant adapter exposes ConformsTo() string returning this value; a host
// compares adapter.ConformsTo() to SuiteVersion at assembly time. The three
// suite packages (storagetest, sessiontest, keymgmttest) step this value in
// lockstep so a host validates a single number at assembly.
const SuiteVersion = "5.0.0"

// Option configures a suite run.
type Option func(*options)

type options struct {
	may bool
}

// WithMay enables MAY-graded cases. MAY cases are skipped by default so an
// adapter can claim compliance on the MUST surface alone; enabling them runs
// the enhanced cases as well.
func WithMay(enabled bool) Option {
	return func(o *options) { o.may = enabled }
}

func newOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// mustCase registers a MUST-graded case. MUST cases always run and never skip.
func mustCase(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	t.Run("MUST/"+name, fn)
}

// mayCase registers a MAY-graded case, skipped unless WithMay(true) is set.
func (o options) mayCase(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	t.Run("MAY/"+name, func(t *testing.T) {
		if !o.may {
			t.Skip("MAY case skipped; pass storagetest.WithMay(true)")
		}
		fn(t)
	})
}

// Fixed time basis for expiry-semantics cases. The suite never consults the
// real clock, so every run is deterministic regardless of when it executes.
var (
	fixedNow     = time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	fixedExpired = time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	fixedAlive   = time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
)

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func expectNotFound(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("error = %v, want storage.ErrNotFound", err)
	}
}

// expectRemovedCount checks a scoped removal's result: no error and exactly
// want records removed. Removing zero records is a success, not an error.
func expectRemovedCount(t *testing.T, got int, err error, want int) {
	t.Helper()
	if err != nil {
		t.Fatalf("scoped removal error = %v, want nil", err)
	}
	if got != want {
		t.Fatalf("scoped removal count = %d, want %d", got, want)
	}
}

func expectEmptySlice[T any](t *testing.T, got []T) {
	t.Helper()
	if got == nil {
		t.Fatal("result is nil, want empty slice")
	}
	if len(got) != 0 {
		t.Fatalf("len = %d, want 0", len(got))
	}
}

// assertCancellationReadMiss checks that a read under a cancelled context
// still surfaces an error instead of fabricating a result or swallowing the
// miss. The sentinel and the cancellation error are both acceptable; a nil
// error is not.
func assertCancellationReadMiss(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("read with cancelled context returned nil error and nil record")
	}
}

// assertCancellationWrite checks the two acceptable outcomes of a write under
// a cancelled context: the cancellation propagates as an error, or the
// adapter legitimately completes (in-memory adapters have no I/O to cancel)
// and the write is then observable. A nil error with no observable effect is
// a swallowed cancellation and fails.
func assertCancellationWrite(t *testing.T, err error, observe func() error) {
	t.Helper()
	if err == nil {
		if obsErr := observe(); obsErr != nil {
			t.Fatalf("write reported success but the record is not observable: %v", obsErr)
		}
		return
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("write with cancelled context returned %v, want context.Canceled", err)
	}
}

// conformanceCredential is the optional adapter credential declared in the
// package documentation.
type conformanceCredential interface {
	ConformsTo() string
}

// takeRounds and takeConcurrency size the concurrent take case: every round
// uses a fresh store holding one code and releases takeConcurrency takers at
// once. Repeating the round widens the chance that a non-atomic take
// interleaves at least once.
const (
	takeRounds      = 200
	takeConcurrency = 16
)

// runNoBackgroundGoroutinesCase asserts that running the representative store
// operations on fresh stores spawns no background goroutines. The measurement
// (boundary sampling, minimum over repetitions, retried rounds after a quiet
// pause) lives in internal/goroutinecheck, shared by the three suite packages.
// The case never runs t.Parallel() — the measurement must be synchronous.
//
// Derived from: ARCHITECTURE-SPINE.md AD-12 (operational contract — store
// adapters must not spawn background goroutines or timers).
func runNoBackgroundGoroutinesCase[T any](t testing.TB, newStore func() T, ops func(T)) {
	t.Helper()
	goroutinecheck.AssertNoBackgroundGoroutines(t, newStore, ops)
}

// maybeAssertConformsTo runs the optional credential check: when the adapter
// exposes ConformsTo, its value must equal SuiteVersion.
func (o options) maybeAssertConformsTo(t *testing.T, name string, store any) {
	t.Helper()
	o.mayCase(t, name, func(t *testing.T) {
		cred, ok := store.(conformanceCredential)
		if !ok {
			return
		}
		if got := cred.ConformsTo(); got != SuiteVersion {
			t.Errorf("ConformsTo() = %q, want %q", got, SuiteVersion)
		}
	})
}
