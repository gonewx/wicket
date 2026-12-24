// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/goroutinecheck"
	"github.com/gonewx/wicket/storage"
)

// SuiteVersion identifies the contract version this suite verifies. A
// compliant adapter exposes ConformsTo() string returning this value; a host
// compares adapter.ConformsTo() to SuiteVersion at assembly time. The three
// suite packages (storagetest, sessiontest, keymgmttest) step this value in
// lockstep so a host validates a single number at assembly.
const SuiteVersion = "7.0.0"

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

// similarSubjects are different subjects that a comparison ignoring case or
// trailing spaces, matching a prefix or reading "_" as a wildcard takes for
// one another. similarClients are client ids of the same kind.
var (
	similarSubjects = []string{"subject-1", "Subject-1", "subject-10", "subject_1", "subject-1 "}
	similarClients  = []string{"client-a", "Client-a", "client-ab", "client_a", "client-a "}
)

// emptySubjectClientPairs are the subject and client arguments of which at
// least one is empty.
var emptySubjectClientPairs = [][2]string{{"", "client-a"}, {"subject-1", ""}, {"", ""}}

// subjectClaims returns one sub claim per subject, in order.
func subjectClaims(subjectIds ...string) []*claims.Claim {
	list := make([]*claims.Claim, 0, len(subjectIds))
	for _, subjectId := range subjectIds {
		list = append(list, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subjectId)))
	}
	return list
}

// subjectPrincipal returns a principal of subjectId, or nil when it is empty.
func subjectPrincipal(subjectId string) *claims.ClaimsPrincipal {
	if subjectId == "" {
		return nil
	}
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims(subjectClaims(subjectId)),
	)))
}

// expectMatchIsExact stores one record per id on a fresh store, removes the
// records of one id and checks that only its record is gone. It does so for
// every id and through every removal. ids are similar subjects or similar
// client ids; found reads the record that store wrote for the same key and id.
func expectMatchIsExact[S any](
	t *testing.T,
	newStore func() S,
	ids []string,
	store func(store S, key, id string) error,
	found func(store S, key, id string) error,
	removals map[string]func(store S, id string) error,
) {
	t.Helper()
	for name, remove := range removals {
		for _, removed := range ids {
			s := newStore()
			for i, id := range ids {
				if err := store(s, fmt.Sprintf("record-%d", i), id); err != nil {
					t.Fatalf("store the record of %q: %v", id, err)
				}
			}
			if err := remove(s, removed); err != nil {
				t.Fatalf("%s(%q): %v", name, removed, err)
			}
			for i, id := range ids {
				err := found(s, fmt.Sprintf("record-%d", i), id)
				if id == removed {
					if !errors.Is(err, storage.ErrNotFound) {
						t.Fatalf("%s(%q): reading the removed record = %v, want ErrNotFound", name, removed, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s(%q) removed the record of %q: %v", name, removed, id, err)
				}
			}
		}
	}
}

// expectOneTakeOrRemoval checks that of the takes and the removals by subject
// that reach one record at the same time only one obtains it: the takes that
// return the record and the counts the removals report add up to one. Every
// round releases them at once on a fresh store. The case only finds a race it
// provokes: a pass does not prove that the store is free of one.
func expectOneTakeOrRemoval[S any](
	t *testing.T,
	newStore func() S,
	store func(store S) error,
	take func(store S) error,
	removals ...func(store S) (int, error),
) {
	t.Helper()
	for round := range takeRounds {
		s := newStore()
		if err := store(s); err != nil {
			t.Fatalf("round %d store: %v", round, err)
		}
		start := make(chan struct{})
		obtained := make([]int, takeConcurrency)
		errs := make([]error, takeConcurrency)
		var wg sync.WaitGroup
		for i := range takeConcurrency {
			wg.Go(func() {
				<-start
				if i%2 == 1 {
					obtained[i], errs[i] = removals[i/2%len(removals)](s)
					return
				}
				switch err := take(s); {
				case err == nil:
					obtained[i] = 1
				case !errors.Is(err, storage.ErrNotFound):
					errs[i] = err
				}
			})
		}
		close(start)
		wg.Wait()
		total := 0
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d caller %d: error = %v, want nil, or ErrNotFound from a take", round, i, err)
			}
			total += obtained[i]
		}
		if total != 1 {
			t.Fatalf("round %d: concurrent takes and removals obtained the record %d times, want exactly 1", round, total)
		}
		expectNotFound(t, take(s))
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
