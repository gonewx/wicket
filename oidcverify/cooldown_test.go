// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"testing"
	"time"
	"unsafe"
)

// laterBy returns a time that a clock reads after start: the monotonic reading
// went on by monotonic, the wall clock by wall. The two differ after the process
// was suspended or the clock was set. The time package makes no such time, so
// the monotonic reading, the second word of a Time, is changed in place; the
// result is checked.
func laterBy(t *testing.T, start time.Time, monotonic, wall time.Duration) time.Time {
	t.Helper()
	later := start.Add(wall)
	reading := (*[2]int64)(unsafe.Pointer(&later))
	reading[1] += int64(monotonic - wall)
	if got := later.Sub(start); got != monotonic {
		t.Fatalf("monotonic difference = %v, want %v", got, monotonic)
	}
	if got := later.Round(0).Sub(start.Round(0)); got != wall {
		t.Fatalf("wall difference = %v, want %v", got, wall)
	}
	return later
}

// The cooldown ends when either clock says so. A clock set back neither lifts
// it nor keeps it from ending.
func TestCooldownClocks(t *testing.T) {
	t.Parallel()

	start := time.Now()
	v := &verifier{lastForcedRefresh: start}
	for name, tc := range map[string]struct {
		monotonic, wall time.Duration
		cooling         bool
	}{
		"at once":                         {cooling: true},
		"just before the end":             {monotonic: time.Minute - 1, wall: time.Minute - 1, cooling: true},
		"at the end":                      {monotonic: time.Minute, wall: time.Minute},
		"suspended for hours":             {monotonic: time.Second, wall: 8 * time.Hour},
		"suspended for a moment":          {monotonic: time.Second, wall: 30 * time.Second, cooling: true},
		"set back by hours":               {monotonic: time.Second, wall: -8 * time.Hour, cooling: true},
		"set back by hours, then a while": {monotonic: time.Minute, wall: time.Minute - 8*time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := v.coolingDownLocked(laterBy(t, start, tc.monotonic, tc.wall)); got != tc.cooling {
				t.Errorf("cooling down = %v, want %v", got, tc.cooling)
			}
		})
	}

	// The clock of a host may have no monotonic reading.
	for name, tc := range map[string]struct {
		wall    time.Duration
		cooling bool
	}{
		"wall clock only":                    {wall: 59 * time.Second, cooling: true},
		"wall clock only, at the end":        {wall: time.Minute},
		"wall clock only, set back a bit":    {wall: -30 * time.Second, cooling: true},
		"wall clock only, set back by hours": {wall: -8 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := &verifier{lastForcedRefresh: start.Round(0)}
			if got := v.coolingDownLocked(start.Round(0).Add(tc.wall)); got != tc.cooling {
				t.Errorf("cooling down = %v, want %v", got, tc.cooling)
			}
		})
	}
}

// A refresh shortly before the process was suspended does not keep the first
// Verify afterwards from fetching the keys again.
func TestSuspensionEndsTheCooldown(t *testing.T) {
	// Taken here because times made in a bubble have no monotonic reading.
	now := time.Now()
	inBubble(t, func(t *testing.T, env *testEnv) {
		v, jwks := newScriptedVerifier(t, env)
		start := now.Add(env.fixedNow.Sub(now))
		env.clock.SetNow(start)
		expectKeyNotFound(t, v, env.signTokenWithKid(t, "unknown-kid", nil))
		jwks.expectRequests(t, 2)

		jwks.publish(rotatedEnvSet(t, env))
		makeOverdue(v, 30*time.Minute)
		env.clock.SetNow(laterBy(t, start, time.Second, 30*time.Minute))
		expectKeyNotFound(t, v, env.signToken(t, nil))
		jwks.expectRequests(t, 3)
	})
}
