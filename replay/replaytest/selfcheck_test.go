// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package replaytest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/replay"
)

// A suite that fails marks the test it runs in as failed, so the checks that
// the suite rejects bad doubles cannot run it in this process. They run this
// test binary again instead, selecting TestDoubleRunsSuite and naming the
// double through doubleEnv, and read the child's exit status and output.

const (
	doubleEnv        = "WICKET_REPLAYTEST_DOUBLE"
	childEntry       = "TestDoubleRunsSuite"
	referenceDouble  = "reference"
	referenceWithMay = "reference-with-may"
	failedPrefix     = "--- FAIL: " + childEntry + "/"
	passedMustPrefix = "--- PASS: " + childEntry + "/MUST/"
)

// badDouble is a registry the suite must reject. rejectedBy names the case,
// as "MUST/<case>" or "MAY/<case>", that has to be among the failing cases;
// may runs the suite with WithMay(true). only marks the doubles for which
// that case has to be the sole failing case, MUST and MAY together: the two
// that read a clock behave correctly for every instant the suite uses except
// the one in the real past, and every double from B12 on breaks one rule that
// only its case exercises.
type badDouble struct {
	name        string
	newRegistry func() replay.Registry
	may         bool
	rejectedBy  string
	only        bool
}

// fake returns a factory of fakeRegistry doubles with the given flaw.
func fake(f flaw) func() replay.Registry {
	return func() replay.Registry { return newFakeRegistry(f) }
}

var badDoubles = []badDouble{
	{"B1-check-then-write", fake(flawCheckThenWrite), false, "MUST/ConcurrentRegisterSingleWinner", false},
	{"B2-forgets-expired-by-own-clock", fake(flawForgetsExpiredByOwnClock), false, "MUST/ExpiredButUnreclaimedIsStillDuplicate", true},
	{"B3-upsert", fake(flawUpsert), false, "MUST/RegisterDuplicateReturnsSentinel", false},
	{"B4-foreign-duplicate-error", fake(flawForeignDuplicateError), false, "MUST/RegisterDuplicateReturnsSentinel", false},
	{"B5-duplicate-overwrites-expiry", fake(flawDuplicateOverwritesExpiry), false, "MUST/DuplicateLeavesExpiryUnchanged", false},
	{"B6-removes-everything", fake(flawRemovesEverything), false, "MUST/RemoveExpiredStrictlyBeforeCutoff", false},
	{"B7-inclusive-cutoff", fake(flawInclusiveCutoff), false, "MUST/RemoveExpiredStrictlyBeforeCutoff", false},
	{"B8-refuses-past-expiry", fake(flawRefusesPastExpiry), false, "MUST/ExpiredButUnreclaimedIsStillDuplicate", true},
	{"B9-accepts-zero-expiry", fake(flawAcceptsZeroExpiry), false, "MUST/RejectsEmptyKeyAndZeroExpiry", false},
	{"stale-credential", fake(flawStaleCredential), false, "MUST/CredentialMatchesWhenExposed", true},
	{"B10-refuses-every-key", wrap(func(f *fakeRegistry) replay.Registry { return refusesEveryKey{f} }), false, "MUST/RegisterFirstSucceeds", false},
	{"B11-cumulative-removed-count", wrap(func(f *fakeRegistry) replay.Registry { return &cumulativeRemovedCount{fakeRegistry: f} }), false, "MUST/RemoveExpiredEmptyAndRepeat", false},
	{"B12-reclaimed-key-not-rerecorded", wrap(func(f *fakeRegistry) replay.Registry { return &reclaimedKeyNotRerecorded{fakeRegistry: f} }), false, "MUST/ReRegisterAfterReclaim", true},
	{"B13-truncates-key", wrap(func(f *fakeRegistry) replay.Registry { return truncatesKey{f} }), false, "MUST/DistinctKeysIndependent", true},
	{"B14-busy-reported-as-duplicate", wrap(func(f *fakeRegistry) replay.Registry { return &busyReportedAsDuplicate{fakeRegistry: f} }), false, "MUST/ConcurrentDistinctKeysAllSucceed", true},
	{"B15-cancellation-as-duplicate", wrap(func(f *fakeRegistry) replay.Registry { return cancellationAsDuplicate{f} }), false, "MUST/CancelledContext", true},
	{"B16-compares-wall-clock", wrap(func(f *fakeRegistry) replay.Registry { return comparesWallClock{f} }), false, "MUST/ExpiryComparedAsInstant", true},
	{"B17-unchecked-overflow", wrap(func(f *fakeRegistry) replay.Registry { return &uncheckedOverflow{fakeRegistry: f} }), true, "MAY/HighContentionSingleWinner", true},
	{"B18-starts-background-goroutines", wrap(func(f *fakeRegistry) replay.Registry { return &startsBackgroundGoroutines{fakeRegistry: f} }), true, "MAY/NoBackgroundGoroutines", true},
	{"B19-truncates-to-second", wrap(func(f *fakeRegistry) replay.Registry { return truncatesToSecond{f} }), true, "MAY/SubSecondExpiryNotRoundedDown", true},
}

// wrap returns a factory that wraps a new reference double with build. Each
// wrapper below overrides only the methods its broken rule needs; everything
// else, ConformsTo included, is the reference double's.
func wrap(build func(*fakeRegistry) replay.Registry) func() replay.Registry {
	return func() replay.Registry { return build(newFakeRegistry(flawNone)) }
}

// B10 refuses every registration as a duplicate.
type refusesEveryKey struct{ *fakeRegistry }

func (refusesEveryKey) Register(context.Context, string, time.Time) error {
	return fmt.Errorf("bad double: %w", replay.ErrDuplicateHandle)
}

// B11 reports how many records it has removed in all calls so far instead of
// in this call.
type cumulativeRemovedCount struct {
	*fakeRegistry
	mu    sync.Mutex
	total int
}

func (r *cumulativeRemovedCount) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	removed, err := r.fakeRegistry.RemoveExpired(ctx, cutoff)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total += removed
	return r.total, err
}

// B12 remembers which keys RemoveExpired reclaimed. Registering such a key
// again returns nil once without recording it, so the key is not a duplicate
// afterwards.
type reclaimedKeyNotRerecorded struct {
	*fakeRegistry
	mu        sync.Mutex
	reclaimed map[string]bool
}

// keys returns the keys the wrapped double holds.
func (r *reclaimedKeyNotRerecorded) keys() map[string]bool {
	r.fakeRegistry.mu.Lock()
	defer r.fakeRegistry.mu.Unlock()
	keys := make(map[string]bool, len(r.fakeRegistry.entries))
	for _, entry := range r.fakeRegistry.entries {
		keys[entry.key] = true
	}
	return keys
}

func (r *reclaimedKeyNotRerecorded) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	before := r.keys()
	removed, err := r.fakeRegistry.RemoveExpired(ctx, cutoff)
	after := r.keys()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key := range before {
		if !after[key] {
			if r.reclaimed == nil {
				r.reclaimed = make(map[string]bool)
			}
			r.reclaimed[key] = true
		}
	}
	return removed, err
}

func (r *reclaimedKeyNotRerecorded) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if key != "" && !expiresAt.IsZero() {
		r.mu.Lock()
		reclaimed := r.reclaimed[key]
		delete(r.reclaimed, key)
		r.mu.Unlock()
		if reclaimed {
			return nil
		}
	}
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

// B13 compares keys by their first 63 characters only.
type truncatesKey struct{ *fakeRegistry }

const truncatedKeyLen = 63

func (r truncatesKey) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if len(key) > truncatedKeyLen {
		key = key[:truncatedKeyLen]
	}
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

// busyHold is how long a B14 call keeps its lock after registering, so calls
// arriving together find it taken.
const busyHold = 10 * time.Millisecond

// B14 lets one registration run at a time and reports a call that finds
// another in flight as a duplicate, whatever its key. Concurrent calls for
// one key still yield one nil and duplicates otherwise; concurrent calls for
// distinct keys yield duplicates too.
type busyReportedAsDuplicate struct {
	*fakeRegistry
	busy sync.Mutex
}

func (r *busyReportedAsDuplicate) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if !r.busy.TryLock() {
		return fmt.Errorf("bad double: busy: %w", replay.ErrDuplicateHandle)
	}
	defer r.busy.Unlock()
	err := r.fakeRegistry.Register(ctx, key, expiresAt)
	time.Sleep(busyHold)
	return err
}

// B15 reports a cancelled context as a duplicate.
type cancellationAsDuplicate struct{ *fakeRegistry }

func (r cancellationAsDuplicate) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("bad double: %w: %w", replay.ErrDuplicateHandle, err)
	}
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

// B16 stores and compares the wall-clock fields of an instant, dropping its
// time zone, so the same instant written in another zone moves.
type comparesWallClock struct{ *fakeRegistry }

func wallClock(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

func (r comparesWallClock) Register(ctx context.Context, key string, expiresAt time.Time) error {
	return r.fakeRegistry.Register(ctx, key, wallClock(expiresAt))
}

func (r comparesWallClock) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	return r.fakeRegistry.RemoveExpired(ctx, wallClock(cutoff))
}

// uncheckedAfter is how many Register calls a B17 registry checks. It leaves
// headroom above the 64 calls the busiest MUST case makes on one registry and
// stays well below the 512 calls of the 512-goroutine MAY case.
const uncheckedAfter = 256

// B17 returns nil without checking from its 257th Register call on.
type uncheckedOverflow struct {
	*fakeRegistry
	calls atomic.Int64
}

func (r *uncheckedOverflow) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if r.calls.Add(1) > uncheckedAfter {
		return nil
	}
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

// leakedGoroutines is how many goroutines a B18 registry starts. Leaking a
// batch rather than one keeps the count above its starting point even when
// goroutines of earlier cases exit while the case samples it; leaking once
// per registry rather than once per call keeps the child process small.
const leakedGoroutines = 64

// B18 starts goroutines that never exit on its first call, like a lazily
// started pool of background workers.
type startsBackgroundGoroutines struct {
	*fakeRegistry
	start sync.Once
}

// never is never closed or sent on.
var never = make(chan struct{})

func (r *startsBackgroundGoroutines) leak() {
	r.start.Do(func() {
		for i := 0; i < leakedGoroutines; i++ {
			go func() { <-never }()
		}
	})
}

func (r *startsBackgroundGoroutines) Register(ctx context.Context, key string, expiresAt time.Time) error {
	r.leak()
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

func (r *startsBackgroundGoroutines) RemoveExpired(ctx context.Context, cutoff time.Time) (int, error) {
	r.leak()
	return r.fakeRegistry.RemoveExpired(ctx, cutoff)
}

// B19 rounds an expiry instant down to the second.
type truncatesToSecond struct{ *fakeRegistry }

func (r truncatesToSecond) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.Truncate(time.Second)
	}
	return r.fakeRegistry.Register(ctx, key, expiresAt)
}

// TestDoubleRunsSuite is the child entry. Run normally it does nothing; with
// doubleEnv set it runs the suite against the named double, with the MAY
// cases when the double asks for them.
func TestDoubleRunsSuite(t *testing.T) {
	name := os.Getenv(doubleEnv)
	if name == "" {
		return
	}
	if name == referenceDouble {
		RunRegistrySuite(t, func() replay.Registry { return newFakeRegistry(flawNone) })
		return
	}
	if name == referenceWithMay {
		RunRegistrySuite(t, func() replay.Registry { return newFakeRegistry(flawNone) }, WithMay(true))
		return
	}
	for _, double := range badDoubles {
		if double.name == name {
			RunRegistrySuite(t, double.newRegistry, WithMay(double.may))
			return
		}
	}
	t.Fatalf("%s names an unknown double %q", doubleEnv, name)
}

// runChildSuite runs the suite against the named double in a child process
// and returns its combined output and whether it exited with a failure.
func runChildSuite(t *testing.T, double string) (output string, failed bool) {
	t.Helper()

	cmd := exec.Command(os.Args[0], "-test.run=^"+childEntry+"$", "-test.v", "-test.count=1", "-test.timeout=2m")
	cmd.Env = append(os.Environ(), doubleEnv+"="+double)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), false
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("running the suite against %s in a child process: %v", double, err)
	}
	return string(out), true
}

// casesReported returns the names the child's verbose output reports with the
// given result prefix, each with whatever part of the subtest name the prefix
// leaves: "MUST/<case>" after failedPrefix, "<case>" after passedMustPrefix.
func casesReported(output, prefix string) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix)
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, " ")
		names = append(names, name)
	}
	return names
}

func TestSuiteRejectsBadDoubles(t *testing.T) {
	for _, double := range badDoubles {
		t.Run(double.name, func(t *testing.T) {
			output, failed := runChildSuite(t, double.name)
			if !failed {
				t.Fatalf("the suite accepted %s; child output:\n%s", double.name, output)
			}
			rejectedBy := casesReported(output, failedPrefix)
			if !slices.Contains(rejectedBy, double.rejectedBy) {
				t.Fatalf("%s did not reject %s; failing cases: %v; child output:\n%s", double.rejectedBy, double.name, rejectedBy, output)
			}
			if double.only && len(rejectedBy) != 1 {
				t.Fatalf("%s must be rejected by %s alone; failing cases: %v", double.name, double.rejectedBy, rejectedBy)
			}
		})
	}
}

// Every MUST and MAY case rejects at least one bad double, so a case whose
// body stopped checking anything would turn TestSuiteRejectsBadDoubles red.
func TestEveryCaseHasBadDouble(t *testing.T) {
	named := make(map[string]bool, len(badDoubles))
	for _, double := range badDoubles {
		named[double.rejectedBy] = true
	}
	var missing []string
	for _, group := range []struct {
		grade string
		cases []suiteCase
	}{{"MUST", mustCases}, {"MAY", mayCases}} {
		for _, c := range group.cases {
			if name := group.grade + "/" + c.name; !named[name] {
				missing = append(missing, name)
			}
		}
	}
	if len(missing) != 0 {
		t.Fatalf("cases no bad double is rejected by: %v", missing)
	}
}

// Without WithMay the suite registers the MUST cases and nothing else: no MAY
// subtest exists, and none is reported as skipped.
func TestSuiteRegistersOnlyMustCasesByDefault(t *testing.T) {
	output, failed := runChildSuite(t, referenceDouble)
	if failed {
		t.Fatalf("the suite rejected the reference double; child output:\n%s", output)
	}

	want := []string{
		"RegisterFirstSucceeds",
		"RegisterDuplicateReturnsSentinel",
		"DuplicateLeavesExpiryUnchanged",
		"ExpiredButUnreclaimedIsStillDuplicate",
		"RemoveExpiredStrictlyBeforeCutoff",
		"RemoveExpiredEmptyAndRepeat",
		"ReRegisterAfterReclaim",
		"DistinctKeysIndependent",
		"ConcurrentRegisterSingleWinner",
		"ConcurrentDistinctKeysAllSucceed",
		"RejectsEmptyKeyAndZeroExpiry",
		"CancelledContext",
		"ExpiryComparedAsInstant",
		"CredentialMatchesWhenExposed",
	}
	if got := casesReported(output, passedMustPrefix); !slices.Equal(got, want) {
		t.Fatalf("passing MUST cases = %v, want %v", got, want)
	}
	for _, unwanted := range []string{childEntry + "/MAY/", "--- SKIP"} {
		if strings.Contains(output, unwanted) {
			t.Fatalf("child output contains %q although MAY cases were not enabled:\n%s", unwanted, output)
		}
	}
}

// With WithMay the three MAY cases are registered under their fixed names and
// actually run: a child process running the suite with WithMay(true) reports
// each of them as passed.
func TestSuiteRegistersMayCasesWhenEnabled(t *testing.T) {
	var names []string
	for _, c := range mayCases {
		names = append(names, c.name)
	}
	want := []string{"HighContentionSingleWinner", "NoBackgroundGoroutines", "SubSecondExpiryNotRoundedDown"}
	if !slices.Equal(names, want) {
		t.Fatalf("MAY cases = %v, want %v", names, want)
	}

	output, failed := runChildSuite(t, referenceWithMay)
	if failed {
		t.Fatalf("the suite with MAY cases rejected the reference double; child output:\n%s", output)
	}
	if got := casesReported(output, "--- PASS: "+childEntry+"/MAY/"); !slices.Equal(got, want) {
		t.Fatalf("passing MAY cases = %v, want %v; child output:\n%s", got, want, output)
	}
}
