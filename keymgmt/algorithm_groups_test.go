// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"testing"
	"time"
)

// openAlgorithms allows the default ES256 and the algorithms of the host's own
// keys.
func openAlgorithms(defaultAlgorithm string) Config {
	cfg := defaultsConfig()
	cfg.AllowedAlgorithms = []string{AlgES256, AlgES384, AlgRS256}
	cfg.DefaultAlgorithm = defaultAlgorithm
	return cfg
}

func managerWith(cfg Config, store RecordStore, clock Clock, logs *logRecorder) *Manager {
	return NewManager(cfg, store, ring(1), clock, rand.Reader, logs.logger())
}

// hostKey stores a key of the host that was made now.
func hostKey(t *testing.T, store RecordStore, clock Clock, algorithm string, phase Phase, lifetime time.Duration, change func(*Record)) *Record {
	t.Helper()
	return seedRecord(t, store, ring(1), algorithm, func(r *Record) {
		r.Phase = phase
		r.CreatedAt = clock.Now()
		r.NotBefore = clock.Now()
		if phase == PhaseCandidate {
			r.NotBefore = clock.Now().Add(day)
		}
		if lifetime > 0 {
			r.NotAfter = clock.Now().Add(lifetime)
		}
		if change != nil {
			change(r)
		}
	})
}

func signingAlgorithm(t *testing.T, store RecordStore, m *Manager) string {
	t.Helper()
	return recordByKid(t, store, signingKid(t, m)).Algorithm
}

func createdOf(t *testing.T, store RecordStore, algorithm string) int {
	t.Helper()
	n := 0
	for _, r := range allRecords(t, store) {
		if r.Algorithm == algorithm {
			n++
		}
	}
	return n
}

const substituteText = "no key of the default algorithm can sign; clients without an algorithm list get another one until the next rotation"

func (l *logRecorder) messages(level slog.Level, text string) []logEntry {
	var out []logEntry
	for _, e := range l.all() {
		if e.level == level && e.message == text {
			out = append(out, e)
		}
	}
	return out
}

// A long-lived key of another algorithm neither signs for everybody nor keeps
// the keys of the default algorithm from being replaced, whenever the host
// writes it.
func TestKeysOfAnotherAlgorithmDoNotDisturbTheRotation(t *testing.T) {
	t.Parallel()

	const gap = 2 * time.Hour
	for _, phase := range []Phase{PhaseActive, PhaseCandidate} {
		for _, waiting := range []bool{false, true} {
			t.Run(fmt.Sprintf("written as %s, successor waiting %v", phase, waiting), func(t *testing.T) {
				t.Parallel()
				clock := newFakeClock()
				store := newSimStore(clock)
				start := clock.Now()
				first := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
				second := managerWith(openAlgorithms(AlgES256), store, skewedClock{clock, 3 * time.Minute}, &logRecorder{})
				written := false
				signers := map[string]bool{}
				for clock.Now().Before(start.Add(300 * day)) {
					due := !clock.Now().Before(start.Add(10 * day))
					if waiting {
						due = due && len(allRecords(t, store)) == 2
					}
					if due && !written {
						written = true
						hostKey(t, store, clock, AlgRS256, phase, 1000*day, nil)
					}
					for _, pair := range [][2]*Manager{{first, second}, {second, first}} {
						kid := signingKid(t, pair[0])
						signers[kid] = true
						if algorithm := recordByKid(t, store, kid).Algorithm; algorithm != AlgES256 {
							t.Fatalf("signing with %s after %v", algorithm, clock.Now().Sub(start))
						}
						if !publishes(pair[1], kid) {
							t.Fatalf("the other instance does not publish the key in use after %v", clock.Now().Sub(start))
						}
					}
					clock.advance(gap)
				}
				if !written {
					t.Fatal("the key of the host was never written")
				}
				if len(signers) != 4 || createdOf(t, store, AlgES256) != 4 {
					t.Errorf("%d keys signed and %d were created in 300 days, want 4 of each", len(signers), createdOf(t, store, AlgES256))
				}
			})
		}
	}
}

// The successor is waiting next to an older candidate of the host then. Taking
// that one for the faster of two would drop the successor and create another at
// every refresh.
func TestACandidateOfTheHostDoesNotReplaceTheSuccessor(t *testing.T) {
	t.Parallel()

	const gap = 30 * time.Minute
	for hours := 0; hours <= 48; hours += 6 {
		t.Run(fmt.Sprintf("written %d hours ahead", hours), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
			signingKid(t, m)
			first := allRecords(t, store)[0]
			// The successor is due at this time.
			due := first.NotAfter.Add(-m.rotationWindow())
			callEvery(m, clock, 6*time.Hour, due.Add(-time.Duration(hours)*time.Hour).Sub(clock.Now()))
			if got := createdOf(t, store, AlgES256); got != 1 {
				t.Fatalf("%d keys of the default algorithm before the rotation, want 1", got)
			}
			other := hostKey(t, store, clock, AlgRS256, PhaseCandidate, 1000*day, nil)
			for clock.Now().Before(due.Add(10 * day)) {
				if got := signingAlgorithm(t, store, m); got != AlgES256 {
					t.Fatalf("signing with %s %v after the successor was due", got, clock.Now().Sub(due))
				}
				if got := createdOf(t, store, AlgES256); got > 2 {
					t.Fatalf("%d keys of the default algorithm %v after the successor was due, want 2", got, clock.Now().Sub(due))
				}
				clock.advance(gap)
			}
			if got := signingKid(t, m); got == first.PublicID || got == other.PublicID {
				t.Error("the successor does not sign")
			}
		})
	}
}

// A newer key of another algorithm does not make a candidate of the host
// pointless, however long it waits.
func TestACandidateOfTheHostOutlastsNewerKeysOfAnotherAlgorithm(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
	callEvery(m, clock, 6*time.Hour, 80*day)
	begin := clock.Now().Add(40 * day)
	waiting := hostKey(t, store, clock, AlgRS256, PhaseCandidate, 1000*day, func(r *Record) { r.NotBefore = begin })
	phaseAt := func(at time.Time) Phase {
		t.Helper()
		if failures := callEvery(m, clock, 6*time.Hour, at.Sub(clock.Now())); failures != 0 {
			t.Fatalf("signing failed %d times", failures)
		}
		return recordByKid(t, store, waiting.PublicID).Phase
	}
	// With requests this frequent the successor takes over before the first key
	// expires. Otherwise the candidate would have to stand in.
	callEvery(m, clock, 6*time.Hour, 8*day)
	callEvery(m, clock, 10*time.Minute, 3*day)
	if got := phaseAt(begin.Add(-day)); got != PhaseCandidate {
		t.Fatalf("the key is %s a day before it may sign, want candidate", got)
	}
	if newest := recordByKid(t, store, signingKid(t, m)); newest.Algorithm != AlgES256 || !newest.CreatedAt.After(waiting.CreatedAt) {
		t.Fatal("no newer key of the default algorithm signs")
	}
	if got := phaseAt(begin.Add(day)); got != PhaseActive {
		t.Errorf("the key is %s a day after it may sign, want active", got)
	}
	if got := signingAlgorithm(t, store, m); got != AlgES256 {
		t.Errorf("signing with %s", got)
	}
}

// The order matters at the first start: the server creates no key of its own
// while the key of the host can sign.
func TestAKeyWrittenBeforeTheFirstStart(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	hostKey(t, store, clock, AlgRS256, PhaseActive, 1000*day, nil)
	m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
	callEvery(m, clock, 6*time.Hour, 200*day)
	if got := signingAlgorithm(t, store, m); got != AlgRS256 || createdOf(t, store, AlgES256) != 0 {
		t.Fatalf("signing with %s and %d keys of the default algorithm, want the key of the host only", got, createdOf(t, store, AlgES256))
	}

	written := hostKey(t, store, clock, AlgES256, PhaseActive, 90*day, nil)
	callEvery(m, clock, 6*time.Hour, 2*day)
	if got := signingKid(t, m); got != written.PublicID {
		t.Fatal("the key of the default algorithm does not take over")
	}
	callEvery(m, clock, 6*time.Hour, 200*day)
	if got := signingAlgorithm(t, store, m); got != AlgES256 || createdOf(t, store, AlgES256) != 3 {
		t.Errorf("signing with %s and %d keys of the default algorithm, want it rotated twice", got, createdOf(t, store, AlgES256))
	}
}

// Neither key has been published long enough at the start, so the older one
// signs first.
func TestTwoKeysWrittenBeforeTheFirstStart(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		ahead time.Duration
		first string
	}{
		"the default algorithm is older": {time.Minute, AlgES256},
		"the default algorithm is newer": {-time.Minute, AlgRS256},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			hostKey(t, store, clock, AlgRS256, PhaseActive, 1000*day, func(r *Record) { r.CreatedAt = clock.Now().Add(-time.Hour) })
			hostKey(t, store, clock, AlgES256, PhaseActive, 90*day, func(r *Record) { r.CreatedAt = clock.Now().Add(-time.Hour - tc.ahead) })
			m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
			if got := signingAlgorithm(t, store, m); got != tc.first {
				t.Fatalf("signing with %s at the start, want %s", got, tc.first)
			}
			callEvery(m, clock, 10*time.Minute, 22*time.Hour)
			if got := signingAlgorithm(t, store, m); got != tc.first {
				t.Fatalf("signing with %s after 22 hours, want %s", got, tc.first)
			}
			callEvery(m, clock, 10*time.Minute, 2*time.Hour)
			if got := signingAlgorithm(t, store, m); got != AlgES256 {
				t.Errorf("signing with %s once both keys are published long enough", got)
			}
		})
	}
}

func TestTheRecordLimitCountsKeysOfEveryAlgorithm(t *testing.T) {
	t.Parallel()

	for foreign, created := range map[int]int{46: 1, 47: 0} {
		t.Run(fmt.Sprintf("%d keys of another algorithm", foreign), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			own := hostKey(t, store, clock, AlgES256, PhaseActive, 12*time.Hour, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-80 * day)
				r.NotBefore = r.CreatedAt
			})
			other := hostKey(t, store, clock, AlgRS256, PhaseActive, 300*day, nil)
			for i := 1; i < foreign; i++ {
				another := copyRecord(other)
				another.Handle = fmt.Sprintf("%s-%d", other.Handle, i)
				another.PublicID = fmt.Sprintf("%s-%d", other.PublicID, i)
				if err := store.Create(context.Background(), another); err != nil {
					t.Fatal(err)
				}
			}
			before := store.created()
			logs := &logRecorder{}
			m := managerWith(openAlgorithms(AlgES256), store, clock, logs)
			if got := signingKid(t, m); got != own.PublicID {
				t.Fatal("does not sign with the key of the default algorithm")
			}
			if got := store.created() - before; got != created {
				t.Fatalf("%d successors created, want %d", got, created)
			}
			if held := logs.count(slog.LevelError, "unexpired"); held != 1-created {
				t.Errorf("%d errors about the limit, want %d", held, 1-created)
			}
		})
	}
}

func TestHigherPriorityReplacesTheDefaultAlgorithm(t *testing.T) {
	t.Parallel()

	for priority, want := range map[int]string{0: AlgES256, 1: AlgRS256} {
		t.Run(fmt.Sprintf("priority %d", priority), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
			signingKid(t, m)
			clock.advance(10 * day)
			hostKey(t, store, clock, AlgRS256, PhaseActive, 1000*day, func(r *Record) { r.Priority = priority })
			if got := signingAlgorithm(t, store, m); got != AlgES256 {
				t.Fatalf("signing with %s before the key of the host was published long enough", got)
			}
			clock.advance(2 * day)
			if got := signingAlgorithm(t, store, m); got != want {
				t.Fatalf("signing with %s, want %s", got, want)
			}
		})
	}
}

func TestAnotherAlgorithmStandsInWhileTheDefaultOneHasNoKey(t *testing.T) {
	t.Parallel()

	for name, lifetime := range map[string]time.Duration{"until it expires": 200 * day, "without an end": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			start := clock.Now()
			logs := &logRecorder{}
			m := managerWith(openAlgorithms(AlgES256), store, clock, logs)
			signingKid(t, m)
			other := hostKey(t, store, clock, AlgRS256, PhaseActive, lifetime, nil)

			// Nobody asks for longer than a rotation takes.
			clock.advance(120 * day)
			for hour := range 48 {
				if got := signingKid(t, m); got != other.PublicID {
					t.Fatalf("signing with %s after %d hours", got, hour)
				}
				entries := logs.messages(slog.LevelWarn, substituteText)
				if len(entries) != hour+1 {
					t.Fatalf("%d warnings after %d hours, want one an hour", len(entries), hour)
				}
				if last := entries[hour]; last.attrs["kid"] != other.PublicID || last.attrs["algorithm"] != AlgRS256 || last.attrs["defaultAlgorithm"] != AlgES256 {
					t.Fatalf("attributes %v", last.attrs)
				}
				// Asking again within the hour does not repeat it.
				clock.advance(30 * time.Minute)
				signingKid(t, m)
				clock.advance(30 * time.Minute)
			}
			if got := createdOf(t, store, AlgES256); got != 1 {
				t.Fatalf("%d keys of the default algorithm, want no new one yet", got)
			}

			if failures := callEvery(m, clock, 3*time.Hour, start.Add(230*day).Sub(clock.Now())); failures != 0 {
				t.Fatalf("signing failed %d times", failures)
			}
			before := len(logs.messages(slog.LevelWarn, substituteText))
			got, keys := signingAlgorithm(t, store, m), createdOf(t, store, AlgES256)
			clock.advance(2 * time.Hour)
			signingKid(t, m)
			repeated := len(logs.messages(slog.LevelWarn, substituteText)) > before
			if lifetime > 0 && (got != AlgES256 || keys != 2 || repeated) {
				t.Errorf("signing with %s of %d keys, warning %v; want the new key of the default algorithm and silence", got, keys, repeated)
			}
			if lifetime == 0 && (got != AlgRS256 || keys != 1 || !repeated) {
				t.Errorf("signing with %s, %d keys of the default algorithm, warning %v; want the key that does not expire", got, keys, repeated)
			}
		})
	}
}

// Otherwise keys written later with the same priority could not replace the
// default algorithm any more.
func TestNewKeysDoNotInheritThePriorityOfAnotherAlgorithm(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	hostKey(t, store, clock, AlgRS256, PhaseActive, 12*time.Hour, func(r *Record) { r.Priority = 7 })
	m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
	signingKid(t, m)
	made := 0
	for _, r := range allRecords(t, store) {
		if r.Algorithm == AlgES256 {
			made++
			if r.Priority != 0 {
				t.Errorf("priority of the new key = %d, want 0", r.Priority)
			}
		}
	}
	if made != 1 {
		t.Fatalf("%d successors, want 1", made)
	}
}

func TestChangeOfTheDefaultAlgorithm(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*fakeClock, *simStore) {
		clock := newFakeClock()
		store := newSimStore(clock)
		m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
		callEvery(m, clock, 6*time.Hour, 20*day)
		return clock, store
	}

	t.Run("only keys of the former one", func(t *testing.T) {
		t.Parallel()
		clock, store := setup(t)
		m := managerWith(openAlgorithms(AlgES384), store, clock, &logRecorder{})
		if got := signingAlgorithm(t, store, m); got != AlgES256 {
			t.Fatalf("signing with %s on the day of the change", got)
		}
		callEvery(m, clock, 6*time.Hour, 60*day)
		if got := signingAlgorithm(t, store, m); got != AlgES256 {
			t.Fatalf("signing with %s before the rotation", got)
		}
		callEvery(m, clock, 6*time.Hour, 12*day)
		if got := signingAlgorithm(t, store, m); got != AlgES384 {
			t.Fatalf("signing with %s after the rotation", got)
		}
	})
	t.Run("a long-lived key of a third one", func(t *testing.T) {
		t.Parallel()
		clock, store := setup(t)
		hostKey(t, store, clock, AlgRS256, PhaseActive, 1000*day, nil)
		former := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
		callEvery(former, clock, 6*time.Hour, 2*day)
		if got := signingAlgorithm(t, store, former); got != AlgES256 {
			t.Fatalf("signing with %s before the change", got)
		}
		m := managerWith(openAlgorithms(AlgES384), store, clock, &logRecorder{})
		if got := signingAlgorithm(t, store, m); got != AlgRS256 {
			t.Fatalf("signing with %s on the day of the change", got)
		}
		callEvery(m, clock, 6*time.Hour, 270*day)
		if got := signingAlgorithm(t, store, m); got != AlgRS256 {
			t.Fatalf("signing with %s after 270 days", got)
		}
	})
	t.Run("a key of the new one was published before", func(t *testing.T) {
		t.Parallel()
		clock, store := setup(t)
		hostKey(t, store, clock, AlgRS256, PhaseActive, 1000*day, nil)
		ready := hostKey(t, store, clock, AlgES384, PhaseCandidate, 90*day, nil)
		former := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
		callEvery(former, clock, 6*time.Hour, 2*day)
		if got := signingAlgorithm(t, store, former); got != AlgES256 {
			t.Fatalf("signing with %s before the change", got)
		}
		m := managerWith(openAlgorithms(AlgES384), store, clock, &logRecorder{})
		if got := signingKid(t, m); got != ready.PublicID {
			t.Fatal("the key of the new default algorithm does not sign at once")
		}
	})
}
