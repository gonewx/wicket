// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand"
	"testing"
	"time"
)

const unripeText = "activating a signing key before it was published long enough, because no other key can sign"

// A server that is asked only now and then notices late that a key is due. The
// next one still has to be published long enough when the old one expires.
func TestSparseRequestsRotateInTime(t *testing.T) {
	t.Parallel()

	longLead := openAlgorithms(AlgES256)
	longLead.RotationInterval = 30 * day
	longLead.ActivationLeadTime = 10 * day
	shortRotation := openAlgorithms(AlgES256)
	shortRotation.RotationInterval = 7 * day
	for name, tc := range map[string]struct {
		cfg      Config
		lead     time.Duration
		rotation time.Duration
	}{
		"defaults":       {openAlgorithms(AlgES256), day, 90 * day},
		"long lead":      {longLead, 10 * day, 30 * day},
		"short rotation": {shortRotation, day, 7 * day},
	} {
		for _, foreign := range []bool{false, true} {
			for _, instances := range []int{1, 2} {
				for seed := range int64(6) {
					t.Run(fmt.Sprintf("%s, key of another algorithm %v, %d instances, seed %d", name, foreign, instances, seed), func(t *testing.T) {
						t.Parallel()
						rng := mathrand.New(mathrand.NewSource(seed))
						clock := newFakeClock()
						store := newSimStore(clock)
						logs := &logRecorder{}
						var managers []*Manager
						for range instances {
							managers = append(managers, managerWith(tc.cfg, store, clock, logs))
						}
						first := signingKid(t, managers[0])
						clock.advance(2 * tc.lead)
						signingKid(t, managers[0])
						if foreign {
							hostKey(t, store, clock, AlgRS256, PhaseActive, 0, nil)
						}
						for start := clock.Now(); clock.Now().Before(start.Add(6 * tc.rotation)); {
							// Whichever instance answers, some request comes within
							// half the lead time.
							kid := signingKid(t, managers[rng.Intn(instances)])
							r := recordByKid(t, store, kid)
							if r.Algorithm != AlgES256 {
								t.Fatalf("signing with %s after %v", r.Algorithm, clock.Now().Sub(start))
							}
							if published := clock.Now().Sub(r.CreatedAt); kid != first && published < tc.lead {
								t.Fatalf("signing with a key published for %v after %v", published, clock.Now().Sub(start))
							}
							clock.advance(tc.lead/4 + time.Duration(rng.Int63n(int64(tc.lead/4)+1)))
						}
						if entries := logs.messages(slog.LevelWarn, unripeText); len(entries) != 0 {
							t.Errorf("%d keys activated early", len(entries))
						}
						if got := createdOf(t, store, AlgES256); got < 6 || got > 8 {
							t.Errorf("%d keys in six rotations", got)
						}
					})
				}
			}
		}
	}
}

// Creating the next key earlier must not make it sign earlier: every key would
// then be used for a shorter time and more keys would be needed.
func TestAnEarlierSuccessorDoesNotShortenTheRotation(t *testing.T) {
	t.Parallel()

	const slack = 15 * time.Minute
	for name, tc := range map[string]struct {
		rotation, lead time.Duration
		// window is how long before the end of a key the next one is created.
		window time.Duration
	}{
		"defaults":                     {90 * day, 0, 36*time.Hour + slack},
		"weekly":                       {7 * day, 0, 36*time.Hour + slack},
		"daily":                        {day, 0, 9*time.Hour + slack},
		"hourly":                       {time.Hour, 0, 37*time.Minute + 30*time.Second},
		"lead of two thirds":           {30 * day, 20 * day, 25*day + slack/2},
		"lead almost the whole period": {2 * day, 47 * time.Hour, 47*time.Hour + 37*time.Minute + 30*time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := defaultsConfig()
			cfg.RotationInterval, cfg.ActivationLeadTime = tc.rotation, tc.lead
			clock := newFakeClock()
			store := newSimStore(clock)
			logs := &logRecorder{}
			m := managerWith(cfg, store, clock, logs)
			start := clock.Now()
			most := 0
			gap := max(5*time.Minute, tc.rotation/500)
			for clock.Now().Before(start.Add(10 * tc.rotation)) {
				signingKid(t, m)
				most = max(most, unexpiredRecords(t, store, clock.Now()))
				clock.advance(gap)
			}
			if logs.count(slog.LevelWarn, "window") != 0 {
				t.Error("warns that the next key is created too early")
			}
			if most != 2 {
				t.Errorf("up to %d unexpired keys, want 2", most)
			}
			records := allRecords(t, store)
			sortByCreation(records)
			if expected := int(10*tc.rotation/(tc.rotation-slack)) + 1; len(records) > expected+1 {
				t.Errorf("%d keys in ten rotations, want about %d", len(records), expected)
			}
			for i, next := range records[1:] {
				last := records[i]
				if ahead := last.NotAfter.Sub(next.CreatedAt); ahead > tc.window || ahead < tc.window-gap {
					// A key can be created only once the one before it signs.
					if last.NotBefore.Add(gap).Before(next.CreatedAt) {
						t.Errorf("key %d created %v before the end of the last one, want %v", i+1, ahead, tc.window)
					}
				}
				late := max(0, next.CreatedAt.Add(m.effectiveLead()).Sub(last.NotAfter.Add(-slack)))
				if want := last.NotAfter.Add(-slack + late); !next.NotBefore.Equal(want) || !next.NotAfter.Equal(want.Add(tc.rotation)) {
					t.Errorf("key %d signs from %v to %v, want %v for one rotation", i+1, next.NotBefore, next.NotAfter, want)
				}
			}
		})
	}
}

// Only a rotation too short for the lead and the room for late refreshes makes
// the window reach the interval, and only then is there a warning.
func TestTheRotationWindowStaysBelowTheInterval(t *testing.T) {
	t.Parallel()

	for rotation := 10 * time.Minute; rotation < 200*day; rotation = rotation * 5 / 3 {
		for _, share := range []int64{0, 1, 10, 25, 45, 60, 80, 99} {
			cfg := defaultsConfig()
			cfg.RotationInterval = rotation
			cfg.ActivationLeadTime = time.Duration(int64(rotation) / 100 * share)
			logs := &logRecorder{}
			m := managerWith(cfg, NewMemoryRecordStore(), newFakeClock(), logs)
			if err := m.checkConfig(); err != nil {
				t.Fatal(err)
			}
			least := m.effectiveLead() + 15*time.Minute
			got := m.rotationWindow()
			if least < rotation && (got < least || got >= rotation) || least >= rotation && got != least {
				t.Errorf("rotation %v, lead %v: window %v, want from %v to less than the rotation", rotation, m.effectiveLead(), got, least)
			}
			if warned := logs.count(slog.LevelWarn, "window") == 1; warned != (least >= rotation) {
				t.Errorf("rotation %v, lead %v: warned %v", rotation, m.effectiveLead(), warned)
			}
		}
	}
}

// Instances of an earlier version created the next key a day ahead and let it
// sign after that day. Their keys are neither doubled nor delayed.
func TestKeysOfAnEarlierVersion(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		left    time.Duration
		waiting bool
		created int
	}{
		"not due":                    {40 * time.Hour, false, 0},
		"due now":                    {30 * time.Hour, false, 1},
		"the next one waits already": {20 * time.Hour, true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			old := hostKey(t, store, clock, AlgES256, PhaseActive, tc.left, func(r *Record) {
				r.CreatedAt = clock.Now().Add(tc.left - 91*day)
				r.NotBefore = r.CreatedAt.Add(day)
			})
			want := old.NotAfter.Add(-15 * time.Minute)
			if tc.waiting {
				hostKey(t, store, clock, AlgES256, PhaseCandidate, 0, func(r *Record) {
					r.CreatedAt = old.NotAfter.Add(-day - 10*time.Minute)
					r.NotBefore = r.CreatedAt.Add(day)
					r.NotAfter = r.NotBefore.Add(90 * day)
					want = r.NotBefore
				})
			}
			before := store.created()
			first := managerWith(defaultsConfig(), store, clock, &logRecorder{})
			second := managerWith(defaultsConfig(), store, skewedClock{clock, 2 * time.Minute}, &logRecorder{})
			for range 6 {
				for _, m := range []*Manager{first, second} {
					if got := signingKid(t, m); got != old.PublicID {
						t.Fatal("the key in use changed")
					}
				}
				clock.advance(10 * time.Minute)
			}
			if got := store.created() - before; got != tc.created {
				t.Fatalf("%d keys created within an hour, want %d", got, tc.created)
			}
			for signingKid(t, first) == old.PublicID {
				clock.advance(5 * time.Minute)
			}
			if late := clock.Now().Sub(want); late < 0 || late > 5*time.Minute {
				t.Errorf("the next key signs %v after it may", late)
			}
			clock.advance(old.NotAfter.Sub(clock.Now()))
			if unexpired := unexpiredRecords(t, store, clock.Now()); unexpired != 1 {
				t.Errorf("%d unexpired keys after the rotation, want 1", unexpired)
			}
		})
	}
}

// With no request for longer the next key is still published for the whole lead
// and still signs for one whole rotation.
func TestASuccessorCreatedLateIsNotCutShort(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newSimStore(clock)
	old := hostKey(t, store, clock, AlgES256, PhaseActive, 20*time.Hour, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-70 * day)
		r.NotBefore = r.CreatedAt
	})
	signingKid(t, managerWith(defaultsConfig(), store, clock, &logRecorder{}))
	records := allRecords(t, store)
	if len(records) != 2 {
		t.Fatalf("%d keys, want 2", len(records))
	}
	sortByCreation(records)
	next, start := records[1], clock.Now().Add(day)
	if records[0].PublicID != old.PublicID || !next.NotBefore.Equal(start) || !next.NotAfter.Equal(start.Add(90*day)) {
		t.Errorf("the next key signs from %v to %v, want 90 days from %v", next.NotBefore, next.NotAfter, start)
	}
}

// Groups of instances that cannot use each other's keys need one next key each,
// and a tight store refuses it just as before.
func TestTheNextKeysOfManyGroups(t *testing.T) {
	t.Parallel()

	for groups, created := range map[int]int{8: 8, 24: 24, 30: 18} {
		t.Run(fmt.Sprintf("%d groups", groups), func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			var managers []*Manager
			var kids []string
			for i := range groups {
				protection := ring(uint32(i) + 1)
				r := seedRecord(t, store, protection, AlgES256, func(r *Record) {
					r.CreatedAt = clock.Now().Add(-60 * day)
					r.NotBefore = r.CreatedAt
					r.NotAfter = clock.Now().Add(30 * time.Hour)
				})
				kids = append(kids, r.PublicID)
				managers = append(managers, NewManager(defaultsConfig(), store, protection, clock, nil, quietLogger()))
			}
			for range 4 {
				for i, m := range managers {
					if got := signingKid(t, m); got != kids[i] {
						t.Fatalf("group %d signs with another key", i)
					}
				}
				clock.advance(10 * time.Minute)
			}
			if got := store.created() - groups; got != created {
				t.Errorf("%d next keys, want %d", got, created)
			}
			if got := unexpiredRecords(t, store, clock.Now()); got > maxRecords {
				t.Errorf("%d unexpired keys", got)
			}
		})
	}
}

// refusingStore refuses updates while refuse is set.
type refusingStore struct {
	RecordStore
	refuse bool
}

func (s *refusingStore) Update(ctx context.Context, r *Record, expected uint64) error {
	if s.refuse {
		return errors.New("read only")
	}
	return s.RecordStore.Update(ctx, r, expected)
}

// A next key that was published for the whole lead need not wait for the time
// it was meant to take over when the key before it is gone earlier.
func TestTheSuccessorStandsInForAKeyThatIsGoneEarly(t *testing.T) {
	t.Parallel()

	const (
		step   = 5 * time.Minute
		offset = 4 * time.Minute
	)
	withdraw := func(r *Record) { r.Phase = PhaseRetired }
	unreadable := func(r *Record) { r.ProtectedPrivateMaterial = []byte("lost") }
	for name, tc := range map[string]struct {
		left time.Duration
		// change is made to the first key; nil lets it end an hour later.
		change   func(*Record)
		foreign  bool
		refusing bool
		// without is how long tokens are not signed with a key of the default
		// algorithm.
		without time.Duration
	}{
		"withdrawn at 11 hours, another algorithm":                  {11 * time.Hour, withdraw, true, false, 0},
		"withdrawn at 11 hours, updates refused":                    {11 * time.Hour, withdraw, false, true, 0},
		"withdrawn at 11 hours, another algorithm, updates refused": {11 * time.Hour, withdraw, true, true, 0},
		"withdrawn at 36 hours, another algorithm":                  {36 * time.Hour, withdraw, true, false, 23*time.Hour + 45*time.Minute},
		"withdrawn at 36 hours, updates refused":                    {36 * time.Hour, withdraw, false, true, 23*time.Hour + 45*time.Minute},
		"withdrawn at 36 hours, nothing else":                       {36 * time.Hour, withdraw, false, false, 0},
		"private key lost at 11 hours, another algorithm":           {11 * time.Hour, unreadable, true, false, 0},
		"end moved from 11 hours to one, another algorithm":         {11 * time.Hour, nil, true, false, 0},
		"end moved from 36 hours to one, another algorithm":         {36 * time.Hour, nil, true, false, 23*time.Hour + 45*time.Minute},
		"end moved from 30 hours to one, another algorithm":         {30 * time.Hour, nil, true, false, 17*time.Hour + 45*time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := &refusingStore{RecordStore: newSimStore(clock)}
			logs := &logRecorder{}
			cfg := openAlgorithms(AlgES256)
			old := hostKey(t, store, clock, AlgES256, PhaseActive, 40*time.Hour, func(r *Record) {
				r.CreatedAt = clock.Now().Add(-50 * day)
				r.NotBefore = r.CreatedAt
			})
			if tc.foreign {
				hostKey(t, store, clock, AlgRS256, PhaseActive, 0, func(r *Record) { r.CreatedAt = clock.Now().Add(-2 * day) })
			}
			// Restarted for the change, so that no private key is remembered.
			start := func() []*Manager {
				return []*Manager{managerWith(cfg, store, clock, logs), managerWith(cfg, store, skewedClock{clock, offset}, logs)}
			}
			managers := start()
			for clock.Now().Before(old.NotAfter.Add(-tc.left)) {
				for _, m := range managers {
					signingKid(t, m)
				}
				clock.advance(step)
			}
			if tc.change == nil {
				tc.change = func(r *Record) { r.NotAfter = clock.Now().Add(time.Hour) }
			}
			hostUpdate(t, store, old.PublicID, tc.change)
			store.refuse = tc.refusing
			managers = start()

			begin := clock.Now()
			var without time.Duration
			for clock.Now().Before(old.NotAfter.Add(day)) {
				for _, m := range managers {
					candidates, err := m.SigningCandidates(context.Background())
					m.settle()
					if err != nil || candidates[0].Credential.Algorithm != AlgES256 {
						if err != nil && tc.foreign {
							t.Fatalf("signing failed: %v", err)
						}
						without = clock.Now().Sub(begin) + step
						continue
					}
					kid := candidates[0].Credential.Kid
					for i, other := range managers {
						if !publishes(other, kid) {
							t.Fatalf("instance %d does not publish the key in use after %v", i, clock.Now().Sub(begin))
						}
					}
					r := recordByKid(t, store, kid)
					if published := clock.Now().Add(offset).Sub(r.CreatedAt); kid != old.PublicID && published < day && (tc.foreign || tc.refusing) {
						t.Fatalf("signing with a key published for %v", published)
					}
				}
				clock.advance(step)
			}
			if d := without - tc.without; d.Abs() > 10*time.Minute || tc.without == 0 && without != 0 {
				t.Errorf("without a key of the default algorithm for %v, want %v", without, tc.without)
			}
			if early := len(logs.messages(slog.LevelWarn, unripeText)); (early > 0) != (tc.left > day+15*time.Minute && !tc.foreign) {
				t.Errorf("%d warnings about a key that was not published long enough", early)
			}
			const notStored = "signing with a key whose activation could not be stored"
			if n := len(logs.messages(slog.LevelWarn, notStored)); (n > 0) != tc.refusing {
				t.Errorf("%d warnings about an activation that could not be stored", n)
			}
			if got := createdOf(t, store, AlgES256); got != 2 {
				t.Errorf("%d keys of the default algorithm, want 2", got)
			}
		})
	}
}

// A host may plan a key for later. The one that was to sign first stands in,
// whichever was created first, and keys of other algorithms never start early.
func TestOnlyTheNextKeyOfTheDefaultAlgorithmStartsEarly(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		laterCreated int // days ago; the next key was created 40 days ago
		laterPhase   Phase
	}{
		"created in the order they are to sign": {30, PhaseCandidate},
		// A key older than the active one of its algorithm is retired.
		"created in the opposite order": {50, PhaseRetired},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newSimStore(clock)
			plan := func(algorithm string, created, starts int) *Record {
				return hostKey(t, store, clock, algorithm, PhaseCandidate, 100*day, func(r *Record) {
					r.CreatedAt = clock.Now().Add(-time.Duration(created) * day)
					r.NotBefore = clock.Now().Add(time.Duration(starts) * day)
				})
			}
			hostKey(t, store, clock, AlgRS256, PhaseActive, 0, func(r *Record) { r.CreatedAt = clock.Now().Add(-9 * day) })
			other := plan(AlgES384, 45, 5)
			next := plan(AlgES256, 40, 10)
			later := plan(AlgES256, tc.laterCreated, 20)
			m := managerWith(openAlgorithms(AlgES256), store, clock, &logRecorder{})
			if got := signingKid(t, m); got != next.PublicID {
				r := recordByKid(t, store, got)
				t.Fatalf("signing with the key of %s created on %v", r.Algorithm, r.CreatedAt)
			}
			for r, phase := range map[*Record]Phase{other: PhaseCandidate, later: tc.laterPhase} {
				if got := recordByKid(t, store, r.PublicID); got.Phase != phase || !got.NotBefore.Equal(r.NotBefore) {
					t.Errorf("the key of %s planned for %v is %s from %v", r.Algorithm, r.NotBefore, got.Phase, got.NotBefore)
				}
			}
		})
	}
}

// Keys withdrawn at any time, requests at any interval and a clock set back
// must not make an instance sign with a key another one does not publish.
func TestKeysWithdrawnAtRandom(t *testing.T) {
	t.Parallel()

	for _, foreign := range []bool{false, true} {
		for _, back := range []time.Duration{0, time.Hour, 3 * day} {
			for _, seed := range simSeeds() {
				t.Run(fmt.Sprintf("another algorithm %v, clock back %v, seed %d", foreign, back, seed), func(t *testing.T) {
					t.Parallel()
					rng := mathrand.New(mathrand.NewSource(seed))
					clock := newFakeClock()
					store := newSimStore(clock)
					cfg := openAlgorithms(AlgES256)
					managers := []*Manager{
						managerWith(cfg, store, clock, &logRecorder{}),
						managerWith(cfg, store, skewedClock{clock, 4 * time.Minute}, &logRecorder{}),
					}
					signingKid(t, managers[0])
					clock.advance(2 * day)
					if foreign {
						hostKey(t, store, clock, AlgRS256, PhaseActive, 0, nil)
					}
					for range 8 {
						var newest *Record
						for _, r := range allRecords(t, store) {
							if r.Phase == PhaseActive && r.Algorithm == AlgES256 && (newest == nil || r.NotAfter.After(newest.NotAfter)) {
								newest = r
							}
						}
						at := newest.NotAfter.Add(-time.Duration(rng.Int63n(int64(33 * time.Hour))))
						end := newest.NotAfter.Add(3 * day)
						withdrawn, returned := false, false
						for clock.Now().Before(end) {
							if !withdrawn && !clock.Now().Before(at) {
								withdrawn = true
								hostUpdate(t, store, newest.PublicID, func(r *Record) { r.Phase = PhaseRetired })
							} else if withdrawn && !returned && clock.Now().After(at.Add(13*time.Hour)) {
								returned = true
								clock.advance(-back)
							}
							for _, i := range rng.Perm(2) {
								kid := signingKid(t, managers[i])
								// An instance may not have seen the change yet.
								if kid != newest.PublicID && !publishes(managers[1-i], kid) {
									t.Fatalf("instance %d signs with a key of %s the other does not publish, %v after the change", i, recordByKid(t, store, kid).Algorithm, clock.Now().Sub(at))
								}
							}
							if clock.Now().Before(at.Add(-3 * day)) {
								clock.advance(day)
							} else {
								clock.advance(time.Minute + time.Duration(rng.Int63n(int64(2*time.Hour))))
							}
						}
						if got := signingAlgorithm(t, store, managers[0]); got != AlgES256 {
							t.Fatalf("signing with %s three days after the rotation", got)
						}
					}
					if got := createdOf(t, store, AlgES256); got > 12 {
						t.Errorf("%d keys for eight withdrawn ones", got)
					}
				})
			}
		}
	}
}
