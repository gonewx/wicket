// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/dp"
)

func TestDeferredManagerWaitsForItsAssembly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var assembly atomic.Pointer[Assembly]
	calls := 0
	m := NewDeferredManager(func() *Assembly { calls++; return assembly.Load() })
	if m.Enabled() || m.AllowedAlgorithms() != nil {
		t.Error("the manager is enabled before its assembly")
	}
	if got, err := m.SigningCandidates(ctx); got != nil || err != nil {
		t.Errorf("SigningCandidates = %v, %v; want nothing", got, err)
	}
	if got, err := m.ValidationKeys(ctx); got != nil || err != nil {
		t.Errorf("ValidationKeys = %v, %v; want nothing", got, err)
	}
	if _, err := m.ExportValidationMaterial(ctx); !errors.Is(err, ErrConfiguration) {
		t.Errorf("ExportValidationMaterial: %v, want ErrConfiguration", err)
	}

	cfg := enabledConfig()
	logs := &logRecorder{}
	assembly.Store(&Assembly{Config: cfg, Store: NewMemoryRecordStore(), Protection: ring(1), Logger: logs.logger()})
	kid := signingKid(t, m)
	if !m.Enabled() || !slices.Equal(m.AllowedAlgorithms(), cfg.AllowedAlgorithms) {
		t.Error("the manager does not run on its assembly")
	}

	// The first assembly stays.
	before := calls
	cfg.AllowedAlgorithms[0] = "changed"
	assembly.Store(&Assembly{Store: NewMemoryRecordStore()})
	if signingKid(t, m) != kid || !m.Enabled() || slices.Contains(m.AllowedAlgorithms(), "changed") {
		t.Error("the manager changed with a later assembly")
	}
	if calls != before {
		t.Error("resolve was called again")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SigningCandidates(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("after Close: %v, want ErrClosed", err)
	}
}

func TestDeferredManagerClosedBeforeItsAssembly(t *testing.T) {
	t.Parallel()

	m := NewDeferredManager(func() *Assembly { return nil })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func(context.Context) error{
		"SigningCandidates":        func(ctx context.Context) error { _, err := m.SigningCandidates(ctx); return err },
		"ValidationKeys":           func(ctx context.Context) error { _, err := m.ValidationKeys(ctx); return err },
		"ExportValidationMaterial": func(ctx context.Context) error { _, err := m.ExportValidationMaterial(ctx); return err },
	} {
		if err := call(context.Background()); !errors.Is(err, ErrClosed) {
			t.Errorf("%s: %v, want ErrClosed", name, err)
		}
	}
}

func TestDeferredManagerIsAssembledOnce(t *testing.T) {
	t.Parallel()

	store := NewMemoryRecordStore()
	var calls atomic.Int32
	m := NewDeferredManager(func() *Assembly {
		calls.Add(1)
		return &Assembly{Config: enabledConfig(), Store: store, Protection: ring(1)}
	})
	t.Cleanup(func() { _ = m.Close() })
	var wait sync.WaitGroup
	for range 16 {
		wait.Go(func() {
			if !m.Enabled() {
				t.Error("not enabled")
			}
			if _, err := m.SigningCandidates(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if got := calls.Load(); got != 1 {
		t.Errorf("resolve was called %d times, want once", got)
	}
}

type untouchableProvider struct{ t *testing.T }

func (p untouchableProvider) Create(string) dp.DataProtector {
	p.t.Error("the protection provider of a disabled manager was used")
	return nil
}

func TestDisabledManagerLeavesTheProtectionAlone(t *testing.T) {
	t.Parallel()

	store := NewMemoryRecordStore()
	record := seedRecord(t, store, ring(1), AlgES256, func(*Record) {})
	m := NewDeferredManager(func() *Assembly { return &Assembly{Store: store, Protection: untouchableProvider{t}} })
	if m.Enabled() {
		t.Error("the manager is enabled")
	}
	keys, err := m.ExportValidationMaterial(context.Background())
	if err != nil || len(keys) != 1 || keys[0].KeyId != record.PublicID {
		t.Errorf("export = %v, %v; want the stored key", keys, err)
	}
}

func TestConfigValidateReportsEverything(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		config Config
		want   []string
	}{
		"disabled":         {config: Config{CacheTTL: -1}},
		"algorithm only":   {config: Config{Enabled: true, AllowedAlgorithms: []string{AlgES256}}},
		"nothing set":      {config: Config{Enabled: true}, want: []string{"AllowedAlgorithms is empty"}},
		"lead not shorter": {config: Config{Enabled: true, AllowedAlgorithms: []string{AlgES256}, RotationInterval: time.Hour, ActivationLeadTime: time.Hour}, want: []string{"ActivationLeadTime is not shorter than RotationInterval"}},
		"several at once": {
			config: Config{Enabled: true, AllowedAlgorithms: []string{"PS256", AlgES256}, DefaultAlgorithm: AlgRS256, CacheTTL: -1, ClockSkew: -1},
			want:   []string{`"PS256"`, `DefaultAlgorithm "RS256" is not one of AllowedAlgorithms`, "CacheTTL is negative", "ClockSkew is negative"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tc.config.Validate()
			if (err != nil) != (len(tc.want) > 0) || (err != nil && !errors.Is(err, ErrConfiguration)) {
				t.Fatalf("Validate = %v", err)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q lacks %q", err, want)
				}
			}
		})
	}
	if got := (Config{RotationInterval: 8 * time.Hour, AllowedAlgorithms: []string{AlgES256}}).WithDefaults(); got.ActivationLeadTime != 2*time.Hour || got.DefaultAlgorithm != AlgES256 || got.CacheTTL != 5*time.Minute {
		t.Errorf("WithDefaults = %+v", got)
	}
}
