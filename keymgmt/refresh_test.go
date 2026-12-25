// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/wicket/dp"
)

var errStoreDown = errors.New("store down: password=hunter2")

// faultStore injects faults into single methods. Every fault receives the
// context of the call and may block, panic or return an error; a nil result
// lets the call through.
type faultStore struct {
	inner *MemoryRecordStore

	mu     sync.Mutex
	lists  int
	list   func(context.Context) error
	create func(context.Context) error
	update func(context.Context) error
}

func newFaultStore() *faultStore { return &faultStore{inner: NewMemoryRecordStore()} }

func (s *faultStore) set(list, create, update func(context.Context) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list, s.create, s.update = list, create, update
}

func (s *faultStore) listCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lists
}

func (s *faultStore) List(ctx context.Context) ([]*Record, error) {
	s.mu.Lock()
	s.lists++
	fault := s.list
	s.mu.Unlock()
	if fault != nil {
		if err := fault(ctx); err != nil {
			return nil, err
		}
	}
	return s.inner.List(ctx)
}

func (s *faultStore) Get(ctx context.Context, h string) (*Record, error) { return s.inner.Get(ctx, h) }

func (s *faultStore) Create(ctx context.Context, r *Record) error {
	s.mu.Lock()
	fault := s.create
	s.mu.Unlock()
	if fault != nil {
		if err := fault(ctx); err != nil {
			return err
		}
	}
	return s.inner.Create(ctx, r)
}

func (s *faultStore) Update(ctx context.Context, r *Record, v uint64) error {
	s.mu.Lock()
	fault := s.update
	s.mu.Unlock()
	if fault != nil {
		if err := fault(ctx); err != nil {
			return err
		}
	}
	return s.inner.Update(ctx, r, v)
}

func (s *faultStore) Delete(ctx context.Context, h string) error { return s.inner.Delete(ctx, h) }

func failing(context.Context) error { return errStoreDown }

func failingAfter(d time.Duration) func(context.Context) error {
	return func(context.Context) error {
		time.Sleep(d)
		return errStoreDown
	}
}

// timed returns how long call takes on the bubble's clock.
func timed(call func()) time.Duration {
	start := time.Now()
	call()
	return time.Since(start)
}

func TestFailingStoreDoesNotQueueRequests(t *testing.T) {
	t.Parallel()

	for _, warm := range []bool{false, true} {
		t.Run(fmt.Sprintf("with a former snapshot %v", warm), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store := newFaultStore()
				m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, quietLogger())
				if warm {
					signingKid(t, m)
					time.Sleep(6 * time.Minute)
				}
				store.set(failingAfter(100*time.Millisecond), nil, nil)
				before := store.listCalls()
				var mu sync.Mutex
				failed := 0
				elapsed := timed(func() {
					var wg sync.WaitGroup
					for i := 0; i < 30; i++ {
						wg.Go(func() {
							var err error
							if i%2 == 0 {
								_, err = m.SigningCandidates(context.Background())
							} else {
								_, err = m.ValidationKeys(context.Background())
							}
							if err != nil {
								mu.Lock()
								failed++
								mu.Unlock()
							}
						})
					}
					wg.Wait()
				})
				if elapsed >= time.Second {
					t.Errorf("30 concurrent calls took %v, want less than a second", elapsed)
				}
				if got := store.listCalls() - before; got != 1 {
					t.Errorf("List was called %d times, want once", got)
				}
				want := 30
				if warm {
					want = 0
				}
				if failed != want {
					t.Errorf("%d calls failed, want %d", failed, want)
				}
			})
		})
	}
}

func TestHangingStoreServesTheFormerSnapshot(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		logs := &logRecorder{}
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, logs.logger())
		kid := signingKid(t, m)
		time.Sleep(6 * time.Minute)
		release := make(chan struct{})
		store.set(func(context.Context) error { <-release; return errStoreDown }, nil, nil)

		first := timed(func() {
			if signing, err := m.SigningCandidates(context.Background()); err != nil || signing[0].Credential.Kid != kid {
				t.Errorf("signing while the store hangs: %v", err)
			}
		})
		if first != time.Second {
			t.Errorf("the first call took %v, want 1s", first)
		}
		next := timed(func() {
			if _, err := m.SigningCandidates(context.Background()); err != nil {
				t.Errorf("second signing call: %v", err)
			}
			if keys, err := m.ValidationKeys(context.Background()); err != nil || len(keys) != 1 {
				t.Errorf("key set while the store hangs: %d keys, %v", len(keys), err)
			}
		})
		if next != 0 {
			t.Errorf("later calls took %v, want no wait", next)
		}
		if got := logs.count(slog.LevelError, ""); got != 0 {
			t.Errorf("%d errors before the time limit, want none", got)
		}
		time.Sleep(30 * time.Second)
		if got := logs.count(slog.LevelError, ""); got != 1 {
			t.Errorf("%d errors after the time limit, want 1", got)
		}
		close(release)
		m.settle()
	})
}

func TestFormerSnapshotIsUsedUntilItsLimit(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		logs := &logRecorder{}
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, logs.logger())
		start := time.Now()
		signingKid(t, m)
		both := func() (error, error) {
			_, signErr := m.SigningCandidates(context.Background())
			_, keysErr := m.ValidationKeys(context.Background())
			return signErr, keysErr
		}
		store.set(failing, nil, nil)
		// 24 hours of lead time less five minutes of clock skew.
		limit := start.Add(day - 5*time.Minute)
		for time.Now().Before(limit) {
			if signErr, keysErr := both(); signErr != nil || keysErr != nil {
				t.Fatalf("%v after the outage began: %v, %v", time.Since(start), signErr, keysErr)
			}
			time.Sleep(17 * time.Minute)
		}
		if signErr, keysErr := both(); signErr == nil || keysErr == nil {
			t.Fatalf("past the limit: signing error %v, key set error %v; want both", signErr, keysErr)
		}
		if logs.count(slog.LevelError, "") == 0 {
			t.Error("no error once the snapshot was too old")
		}

		store.set(nil, nil, nil)
		time.Sleep(30 * time.Second)
		if signErr, keysErr := both(); signErr != nil || keysErr != nil {
			t.Fatalf("after recovery: %v, %v", signErr, keysErr)
		}
		if logs.count(slog.LevelInfo, "failures") != 1 {
			t.Error("the recovery was not logged once")
		}
		m.settle()

		// A new outage starts over with short pauses.
		time.Sleep(6 * time.Minute)
		store.set(failing, nil, nil)
		before := store.listCalls()
		for i, pause := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second} {
			both()
			if got := store.listCalls() - before; got != i+1 {
				t.Fatalf("attempt %d: the store was read %d times", i+1, got)
			}
			time.Sleep(pause - time.Millisecond)
			both()
			if got := store.listCalls() - before; got != i+1 {
				t.Fatalf("the store was read again within the pause of %v", pause)
			}
			time.Sleep(time.Millisecond)
		}
	})
}

type tenantKey struct{}

func TestRefreshIsDetachedFromTheRequest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		var mu sync.Mutex
		var problems []string
		check := func(ctx context.Context) error {
			mu.Lock()
			defer mu.Unlock()
			if ctx.Value(tenantKey{}) != nil {
				problems = append(problems, "sees a value of the request")
			}
			if _, ok := ctx.Deadline(); !ok {
				problems = append(problems, "has no deadline")
			}
			if ctx.Err() != nil {
				problems = append(problems, "is cancelled")
			}
			return nil
		}
		store.set(check, check, check)
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, quietLogger())
		ctx, cancel := context.WithCancel(context.WithValue(context.Background(), tenantKey{}, "tenant"))
		cancel()
		_, _ = m.SigningCandidates(ctx)
		if _, err := m.SigningCandidates(context.Background()); err != nil {
			t.Errorf("the next caller: %v", err)
		}
		m.settle()
		if store.listCalls() == 0 {
			t.Error("the store was never read")
		}
		if len(problems) != 0 {
			t.Errorf("the context of the store: %v", problems)
		}
	})
}

func TestFailedWritesDoNotFailTheKeySet(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newFaultStore()
	seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-91 * day)
		r.NotAfter = clock.Now().Add(-day)
	})
	next := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.Phase = PhaseCandidate
		r.CreatedAt = clock.Now().Add(-3 * day)
		r.NotBefore = clock.Now().Add(-2 * day)
		r.NotAfter = clock.Now().Add(88 * day)
	})
	store.set(nil, failing, failing)
	logs := &logRecorder{}
	m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, logs.logger())
	keys, err := m.ValidationKeys(context.Background())
	if err != nil || len(keys) != 2 {
		t.Fatalf("key set: %d keys, %v; want 2", len(keys), err)
	}
	if got := signingKid(t, m); got != next.PublicID {
		t.Fatal("does not sign with the ripe candidate")
	}
	if logs.count(slog.LevelWarn, "operation") == 0 {
		t.Fatal("no warning about the failed write")
	}
	if strings.Contains(logs.text(), "hunter2") {
		t.Fatal("the log carries the text of the store error")
	}
}

func TestCleanupDoesNotDelaySigning(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		now := time.Now()
		for i := 0; i < 300; i++ {
			if err := store.inner.Create(context.Background(), &Record{
				Handle: fmt.Sprintf("old-%d", i), PublicID: fmt.Sprintf("old-kid-%d", i),
				Purpose: PurposeTokenSigning, Algorithm: AlgES256, Phase: PhaseRetained,
				CreatedAt: now.Add(-200 * day), NotAfter: now.Add(-110 * day), RetainUntil: now.Add(-90 * day),
			}); err != nil {
				t.Fatal(err)
			}
		}
		slow := func(context.Context) error { time.Sleep(40 * time.Millisecond); return nil }
		store.set(nil, slow, slow)
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, quietLogger())
		if got := timed(func() {
			if _, err := m.SigningCandidates(context.Background()); err != nil {
				t.Errorf("signing candidates: %v", err)
			}
		}); got >= time.Second {
			t.Errorf("the first caller waited %v, want less than a second", got)
		}
		m.settle()
		if got := time.Since(now); got < 10*time.Second || got > 10*time.Second+100*time.Millisecond {
			t.Errorf("the refresh ended after %v, want 10s", got)
		}
		left := countPhase(t, store.inner, PhaseRetained)
		if left == 0 || left == 300 {
			t.Fatalf("%d of 300 records left, want part of them", left)
		}
		time.Sleep(6 * time.Minute)
		signingKid(t, m)
		if got := countPhase(t, store.inner, PhaseRetained); got != 0 {
			t.Errorf("%d records left after the second refresh, want none", got)
		}
	})
}

func TestPanickingStoreFailsTheRefreshOnly(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		store.set(func(context.Context) error { panic("private material") }, nil, nil)
		logs := &logRecorder{}
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, logs.logger())
		_, err := m.SigningCandidates(context.Background())
		if err == nil || strings.Contains(err.Error(), "private material") {
			t.Errorf("error = %v, want one without the panic value", err)
		}
		m.settle()
		if logs.count(slog.LevelError, "") == 0 || strings.Contains(logs.text(), "private material") {
			t.Errorf("log = %q, want an error without the panic value", logs.text())
		}
		store.set(nil, nil, nil)
		time.Sleep(time.Second)
		if _, err := m.SigningCandidates(context.Background()); err != nil {
			t.Errorf("after the panic: %v", err)
		}
		m.settle()
	})
}

// leakyProtection repeats the data it is given in its errors or panics.
type leakyProtection struct {
	keyring
	panics bool
}

func (p leakyProtection) Create(string) dp.DataProtector { return p }

func (p leakyProtection) Unprotect(data []byte) ([]byte, error) {
	plain, err := p.keyring.Unprotect(data)
	if err != nil {
		return nil, err
	}
	if p.panics {
		panic(fmt.Sprintf("leak:%x", plain))
	}
	return nil, fmt.Errorf("leak:%x", plain)
}

func TestFailuresLeakNothing(t *testing.T) {
	t.Parallel()

	leak := func(what string) func(context.Context) error {
		return func(context.Context) error { return errors.New("leak:" + what) }
	}
	for name, tc := range map[string]struct {
		provider             dp.DataProtectionProvider
		list, create, update func(context.Context) error
	}{
		"list fails":         {provider: ring(1), list: leak("list")},
		"create fails":       {provider: ring(2), create: leak("create")},
		"update fails":       {provider: ring(2), update: leak("update")},
		"list panics":        {provider: ring(1), list: func(context.Context) error { panic("leak:list") }},
		"update panics":      {provider: ring(2), update: func(context.Context) error { panic("leak:update") }},
		"provider fails":     {provider: leakyProtection{keyring: ring(1)}},
		"provider panics":    {provider: leakyProtection{keyring: ring(1), panics: true}},
		"provider truncates": {provider: keyring{write: 1, read: []uint32{1}, limit: 40}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			store := newFaultStore()
			var secrets []string
			for _, notAfter := range []time.Duration{-time.Hour, 50 * day} {
				secrets = append(secrets, seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
					r.CreatedAt = clock.Now().Add(-40 * day)
					r.NotAfter = clock.Now().Add(notAfter)
				}).Handle)
			}
			store.set(tc.list, tc.create, tc.update)
			logs := &logRecorder{}
			m := NewManager(defaultsConfig(), store, tc.provider, clock, rand.Reader, logs.logger())
			var texts []string
			for i := 0; i < 3; i++ {
				_, signErr := m.SigningCandidates(context.Background())
				_, keysErr := m.ValidationKeys(context.Background())
				m.settle()
				for _, err := range []error{signErr, keysErr} {
					if err != nil {
						texts = append(texts, err.Error())
					}
				}
				clock.advance(6 * time.Minute)
			}
			texts = append(texts, logs.text())
			for _, r := range allRecords(t, store.inner) {
				secrets = append(secrets, r.Handle)
			}
			all := strings.Join(texts, "\n")
			for _, secret := range append(secrets, "leak:") {
				if strings.Contains(all, secret) {
					t.Fatalf("%q appears in an error or in the log: %s", secret, all)
				}
			}
			if all == "\n" || all == "" {
				t.Fatal("the failure left no trace")
			}
		})
	}
}

func TestClockSetBackKeepsServing(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newFaultStore()
	m := NewManager(defaultsConfig(), store, ring(1), clock, rand.Reader, quietLogger())
	kid := signingKid(t, m)
	before := store.listCalls()
	clock.advance(-time.Hour)
	store.set(failing, nil, nil)
	if got := signingKid(t, m); got != kid {
		t.Fatal("does not serve the former snapshot")
	}
	if store.listCalls() == before {
		t.Fatal("did not read the store again")
	}
}

func TestExpiredKeyDoesNotSignDuringAnOutage(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	store := newFaultStore()
	key := seedRecord(t, store, ring(1), AlgES256, func(r *Record) {
		r.CreatedAt = clock.Now().Add(-80 * day)
		r.NotAfter = clock.Now().Add(2 * time.Hour)
	})
	m := newDefaultsManager(store, clock, ring(1))
	if got := signingKid(t, m); got != key.PublicID {
		t.Fatal("does not sign with its key")
	}
	store.set(failing, nil, nil)
	clock.advance(time.Hour)
	if got := signingKid(t, m); got != key.PublicID {
		t.Fatal("does not sign from the former snapshot")
	}
	clock.advance(time.Hour)
	_, err := m.SigningCandidates(context.Background())
	m.settle()
	if !errors.Is(err, ErrNoSigningKey) {
		t.Fatalf("error after expiry = %v, want ErrNoSigningKey", err)
	}
	if !errors.Is(err, errStoreDown) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error = %v, want the type of the store failure without its text", err)
	}
	if !publishes(m, key.PublicID) {
		t.Fatal("the expired key is no longer published")
	}
}

// panickingClock panics on the calls listed in panics.
type panickingClock struct {
	*fakeClock
	mu     sync.Mutex
	calls  int
	panics map[int]bool
}

func (c *panickingClock) Now() time.Time {
	c.mu.Lock()
	c.calls++
	fail := c.panics[c.calls]
	c.mu.Unlock()
	if fail {
		panic("clock failure")
	}
	return c.fakeClock.Now()
}

func TestPanickingClockFailsTheRefreshOnly(t *testing.T) {
	t.Parallel()

	// The first call comes from the caller, the next ones from the refresh.
	clock := &panickingClock{fakeClock: newFakeClock(), panics: map[int]bool{2: true, 3: true}}
	m := newDefaultsManager(NewMemoryRecordStore(), clock, ring(1))
	if _, err := m.SigningCandidates(context.Background()); err == nil {
		t.Fatal("no error although the refresh failed")
	}
	m.settle()
	clock.advance(time.Second)
	signingKid(t, m)
}
