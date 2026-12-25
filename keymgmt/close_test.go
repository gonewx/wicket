// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestCloseEndsARunningRefresh(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		store.set(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }, nil, nil)
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, quietLogger())
		waiting := make(chan error)
		go func() {
			_, err := m.SigningCandidates(context.Background())
			waiting <- err
		}()
		synctest.Wait()
		if got := timed(func() {
			if err := m.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}); got != 0 {
			t.Errorf("Close took %v, want no wait", got)
		}
		if err := <-waiting; !errors.Is(err, ErrClosed) {
			t.Errorf("the waiting caller got %v, want ErrClosed", err)
		}
		calls := store.listCalls()
		if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrClosed) {
			t.Errorf("SigningCandidates after Close: %v, want ErrClosed", err)
		}
		if _, err := m.ValidationKeys(context.Background()); !errors.Is(err, ErrClosed) {
			t.Errorf("ValidationKeys after Close: %v, want ErrClosed", err)
		}
		if _, err := m.ExportValidationMaterial(context.Background()); !errors.Is(err, ErrClosed) {
			t.Errorf("ExportValidationMaterial after Close: %v, want ErrClosed", err)
		}
		if store.listCalls() != calls {
			t.Error("the store was read after Close")
		}
		if err := m.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
		// The bubble fails the test when a goroutine is left behind.
	})
}

func TestCloseDoesNotWaitForeverForTheStore(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		store := newFaultStore()
		m := NewManager(defaultsConfig(), store, ring(1), nil, rand.Reader, quietLogger())
		signingKid(t, m)
		time.Sleep(6 * time.Minute)
		release := make(chan struct{})
		store.set(func(context.Context) error { <-release; return nil }, nil, nil)
		if _, err := m.SigningCandidates(context.Background()); err != nil {
			t.Errorf("signing candidates: %v", err)
		}
		if got := timed(func() {
			if err := m.Close(); err == nil {
				t.Error("Close reported no error although the store never returned")
			}
		}); got != 5*time.Second {
			t.Errorf("Close took %v, want 5s", got)
		}
		if err := m.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
		close(release)
		synctest.Wait()
		if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrClosed) {
			t.Errorf("after the store returned: %v, want ErrClosed", err)
		}
	})
}

func TestCloseOfAnUnusedManager(t *testing.T) {
	t.Parallel()

	m := NewManager(Config{}, nil, nil, nil, nil, nil)
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := m.SigningCandidates(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("SigningCandidates after Close: %v, want ErrClosed", err)
	}
}
