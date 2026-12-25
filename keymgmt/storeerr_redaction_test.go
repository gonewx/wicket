// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/test/storeerrecho"
)

type storeErrRedactionClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *storeErrRedactionClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *storeErrRedactionClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type storeErrRedactionProvider struct{}

func (storeErrRedactionProvider) Create(string) dp.DataProtector { return storeErrRedactionProtector{} }

type storeErrRedactionProtector struct{}

func (p storeErrRedactionProtector) Create(string) dp.DataProtector { return p }

func (storeErrRedactionProtector) Protect(data []byte) []byte {
	return append([]byte("protected:"), data...)
}

func (storeErrRedactionProtector) Unprotect(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte("protected:")) {
		return nil, errors.New("not protected")
	}
	return data[len("protected:"):], nil
}

func storeErrRedactionConfig() keymgmt.Config {
	return keymgmt.Config{
		Enabled:            true,
		AutoCreate:         true,
		RotationInterval:   time.Hour,
		ActivationLeadTime: 10 * time.Minute,
		RetentionDuration:  20 * time.Minute,
		AllowedAlgorithms:  []string{keymgmt.AlgES256},
		DefaultAlgorithm:   keymgmt.AlgES256,
		CacheTTL:           time.Minute,
		ClockSkew:          time.Minute,
	}
}

// TestStoreErrRedactionManager drives each record store call of the exported
// Manager methods into an echoing failure and checks that neither the
// returned error nor the manager's log carries the echo marker or the record
// handle and kid, while errors.Is still reaches the store error (DW-614).
//
// The List rows fail the first read; the Create row fails the bootstrap of
// the first key; the Update row starts from a store whose only active key has
// expired, so activating the key created in its place fails. The signing entry
// names the missing key first. A failed Update does not fail the key set, so
// that row looks for the operation in the log only. Every row uses a fresh
// manager, so no former snapshot masks the error.
func TestStoreErrRedactionManager(t *testing.T) {
	t.Parallel()

	entries := []struct {
		entry string
		call  func(*keymgmt.Manager) error
	}{
		{entry: "Manager.SigningCandidates", call: func(m *keymgmt.Manager) error {
			_, err := m.SigningCandidates(context.Background())
			return err
		}},
		{entry: "Manager.ValidationKeys", call: func(m *keymgmt.Manager) error {
			_, err := m.ValidationKeys(context.Background())
			return err
		}},
		{entry: "Manager.ExportValidationMaterial", call: func(m *keymgmt.Manager) error {
			_, err := m.ExportValidationMaterial(context.Background())
			return err
		}},
	}
	failures := []struct {
		method string
		want   string
		// seed prepares the inner store and returns the record texts the
		// error must not carry.
		seed func(t *testing.T, inner keymgmt.RecordStore, clock *storeErrRedactionClock) []string
	}{
		{method: "List", want: "list key records: *storeerrecho.Error"},
		{method: "Create", want: "create key record: *storeerrecho.Error"},
		{method: "Update", want: "update key record: *storeerrecho.Error", seed: seedExpiredActiveKey},
	}

	for _, entry := range entries {
		for _, failure := range failures {
			// ExportValidationMaterial only lists the records; it never
			// creates or moves a key.
			if entry.entry == "Manager.ExportValidationMaterial" && failure.method != "List" {
				continue
			}
			t.Run(entry.entry+"/"+failure.method, func(t *testing.T) {
				t.Parallel()

				clock := &storeErrRedactionClock{now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
				inner := keymgmt.NewMemoryRecordStore()
				var secrets []string
				if failure.seed != nil {
					secrets = failure.seed(t, inner, clock)
				}
				store := &storeerrecho.KeymgmtRecordStore{Inner: inner, Fail: storeerrecho.Only(failure.method)}
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				manager := keymgmt.NewManager(storeErrRedactionConfig(), store, storeErrRedactionProvider{}, clock, rand.Reader, logger)

				err := entry.call(manager)
				// The cleanup logs after the call has returned.
				if closeErr := manager.Close(); closeErr != nil {
					t.Fatalf("Close: %v", closeErr)
				}
				if failed := store.Failed(); len(failed) == 0 || failed[0] != failure.method {
					t.Fatalf("failed = %v, want %s first", failed, failure.method)
				}
				if leaks := storeerrecho.Leaks(logs.String(), secrets...); len(leaks) > 0 {
					t.Fatalf("log %q leaks %v", logs.String(), leaks)
				}
				if entry.entry == "Manager.ValidationKeys" && failure.method == "Update" {
					if err != nil {
						t.Fatalf("a failed Update failed the key set: %v", err)
					}
					if !strings.Contains(logs.String(), "operation=\"update key record\" errorType=*storeerrecho.Error") {
						t.Fatalf("log %q does not name the failed operation", logs.String())
					}
					return
				}
				if err == nil {
					t.Fatalf("%s did not surface the %s failure", entry.entry, failure.method)
				}
				if !errors.Is(err, storeerrecho.ErrEcho) {
					t.Fatalf("errors.Is(%v, ErrEcho) = false", err)
				}
				want := failure.want
				if entry.entry == "Manager.SigningCandidates" && failure.method != "List" {
					if !errors.Is(err, keymgmt.ErrNoSigningKey) {
						t.Fatalf("errors.Is(%v, ErrNoSigningKey) = false", err)
					}
					want = keymgmt.ErrNoSigningKey.Error() + "\n" + want
				}
				if err.Error() != want {
					t.Fatalf("error = %q, want %q", err, want)
				}
				if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
					t.Fatalf("error %q leaks %v", err, leaks)
				}
			})
		}
	}
}

// seedExpiredActiveKey bootstraps one active key through a manager over
// inner, then moves the clock past its signing window, so the next
// reconciliation moves it into retention with Update. It returns the handle
// and kid of the key.
func seedExpiredActiveKey(t *testing.T, inner keymgmt.RecordStore, clock *storeErrRedactionClock) []string {
	t.Helper()
	seeder := keymgmt.NewManager(storeErrRedactionConfig(), inner, storeErrRedactionProvider{}, clock, rand.Reader, nil)
	if _, err := seeder.SigningCandidates(context.Background()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := seeder.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	records, err := inner.List(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatalf("records = %d, %v; want one", len(records), err)
	}
	clock.advance(2 * time.Hour)
	secrets := []string{records[0].Handle, records[0].PublicID}
	for _, secret := range secrets {
		if strings.TrimSpace(secret) == "" {
			t.Fatal("seeded record has an empty handle or kid")
		}
	}
	return secrets
}
