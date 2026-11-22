// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

type testEntity struct {
	Value string
}

func (t *testEntity) New() *testEntity {
	return &testEntity{}
}

type testFactory struct {
	callCount int
	err       error
}

func (f *testFactory) Create(name string) (*testEntity, error) {
	f.callCount++
	if f.err != nil {
		return &testEntity{}, f.err
	}
	return &testEntity{Value: "created-" + name}, nil
}

func TestOptionsMonitorCurrentValue(t *testing.T) {
	t.Parallel()

	factory := &testFactory{}
	monitor := NewOptionsMonitor[*testEntity](factory)

	val, err := monitor.CurrentValue()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val.Value != "created-" {
		t.Fatalf("expected value %q, got %q", "created-", val.Value)
	}
}

func TestOptionsMonitorGetByName(t *testing.T) {
	t.Parallel()

	factory := &testFactory{}
	monitor := NewOptionsMonitor[*testEntity](factory)

	val, err := monitor.Get("custom")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val.Value != "created-custom" {
		t.Fatalf("expected value %q, got %q", "created-custom", val.Value)
	}
}

func TestOptionsMonitorCachesResults(t *testing.T) {
	t.Parallel()

	factory := &testFactory{}
	monitor := NewOptionsMonitor[*testEntity](factory)

	v1, _ := monitor.Get("x")
	v2, _ := monitor.Get("x")

	if factory.callCount != 1 {
		t.Fatalf("expected factory called once, got %d", factory.callCount)
	}
	if v1 != v2 {
		t.Fatal("expected same pointer from cache")
	}
}

func TestOptionsMonitorEmptyNameFallsBackToDefault(t *testing.T) {
	t.Parallel()

	factory := &testFactory{}
	monitor := NewOptionsMonitor[*testEntity](factory)

	v1, _ := monitor.CurrentValue()
	v2, _ := monitor.Get("")

	if factory.callCount != 1 {
		t.Fatalf("expected factory called once for empty name, got %d", factory.callCount)
	}
	if v1 != v2 {
		t.Fatal("expected same pointer for empty name and CurrentValue")
	}
}

func TestOptionsMonitorPropagatesFactoryError(t *testing.T) {
	t.Parallel()

	factory := &testFactory{err: fmt.Errorf("factory failed")}
	monitor := NewOptionsMonitor[*testEntity](factory)

	_, err := monitor.Get("failing")
	if err == nil {
		t.Fatal("expected error from factory")
	}
	if err.Error() != "factory failed" {
		t.Fatalf("expected %q, got %q", "factory failed", err.Error())
	}
}

func TestOptionsMonitorDistinctNamesCreateDistinctEntries(t *testing.T) {
	t.Parallel()

	factory := &testFactory{}
	monitor := NewOptionsMonitor[*testEntity](factory)

	v1, _ := monitor.Get("a")
	v2, _ := monitor.Get("b")

	if factory.callCount != 2 {
		t.Fatalf("expected factory called twice, got %d", factory.callCount)
	}
	if v1 == v2 {
		t.Fatal("expected different pointers for distinct names")
	}
	if v1.Value != "created-a" || v2.Value != "created-b" {
		t.Fatalf("unexpected values: a=%q, b=%q", v1.Value, v2.Value)
	}
}

// atomicFactory is a concurrency-safe OptionsFactory whose call count is atomic;
// names listed in fail return an error instead of a value.
type atomicFactory struct {
	calls atomic.Int32
	fail  map[string]bool
}

func (f *atomicFactory) Create(name string) (*testEntity, error) {
	f.calls.Add(1)
	if f.fail[name] {
		return &testEntity{}, errors.New("create failed: " + name)
	}
	return &testEntity{Value: "created-" + name}, nil
}

// TestOptionsMonitorConcurrentGet verifies concurrent Get calls for the same
// name return the same cached value without a data race, and that a factory
// error is returned to every caller and never cached.
func TestOptionsMonitorConcurrentGet(t *testing.T) {
	t.Parallel()

	factory := &atomicFactory{fail: map[string]bool{"bad": true}}
	monitor := NewOptionsMonitor[*testEntity](factory)

	const workers = 32
	values := make([]*testEntity, workers)
	errs := make([]error, workers)
	badErrs := make([]error, workers)
	var start, done sync.WaitGroup
	start.Add(1)
	done.Add(workers)
	for i := range workers {
		go func() {
			defer done.Done()
			start.Wait()
			values[i], errs[i] = monitor.Get("shared")
			_, badErrs[i] = monitor.Get("bad")
		}()
	}
	start.Done()
	done.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d: unexpected error: %v", i, errs[i])
		}
		if values[i] != values[0] {
			t.Fatalf("worker %d: got a different instance than worker 0", i)
		}
		if values[i].Value != "created-shared" {
			t.Fatalf("worker %d: value = %q, want %q", i, values[i].Value, "created-shared")
		}
		if badErrs[i] == nil {
			t.Fatalf("worker %d: expected factory error for %q", i, "bad")
		}
	}
	// One creation for "shared" plus one per failing (uncached) "bad" call.
	if got, want := factory.calls.Load(), int32(1+workers); got != want {
		t.Fatalf("factory calls = %d, want %d", got, want)
	}
}
