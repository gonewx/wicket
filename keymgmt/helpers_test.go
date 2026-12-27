// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/wicket/dp"
)

// logRecorder collects log records.
type logRecorder struct {
	mu      sync.Mutex
	entries []logEntry
}

type logEntry struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

func (l *logRecorder) logger() *slog.Logger { return slog.New(l) }

func (l *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (l *logRecorder) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logRecorder) WithGroup(string) slog.Handler            { return l }

func (l *logRecorder) Handle(_ context.Context, r slog.Record) error {
	entry := logEntry{level: r.Level, message: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool {
		entry.attrs[a.Key] = a.Value.String()
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, entry)
	return nil
}

func (l *logRecorder) all() []logEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]logEntry(nil), l.entries...)
}

// count returns the number of records of a level that carry the attribute key,
// or all of that level for an empty key.
func (l *logRecorder) count(level slog.Level, key string) int {
	n := 0
	for _, e := range l.all() {
		if _, ok := e.attrs[key]; e.level == level && (ok || key == "") {
			n++
		}
	}
	return n
}

func (l *logRecorder) text() string {
	var b strings.Builder
	for _, e := range l.all() {
		fmt.Fprintf(&b, "%s %s %v\n", e.level, e.message, e.attrs)
	}
	return b.String()
}

// seedRecord stores a real key protected by provider; mutate sets the phase
// and the times.
func seedRecord(t *testing.T, store RecordStore, provider dp.DataProtectionProvider, alg string, mutate func(*Record)) *Record {
	t.Helper()
	gen, err := generateKey(alg, rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	record := &Record{
		Handle:                   "handle-" + gen.publicID,
		PublicID:                 gen.publicID,
		Purpose:                  PurposeTokenSigning,
		Algorithm:                alg,
		Phase:                    PhaseActive,
		PublicMaterial:           gen.publicDER,
		ProtectedPrivateMaterial: provider.Create(protectionPurpose).Protect(gen.privateDER),
		Format:                   protectionFormatV1,
	}
	mutate(record)
	if err := store.Create(context.Background(), record); err != nil {
		t.Fatalf("seed record: %v", err)
	}
	return record
}

func recordByKid(t *testing.T, store RecordStore, kid string) *Record {
	t.Helper()
	for _, r := range allRecords(t, store) {
		if r.PublicID == kid {
			return r
		}
	}
	t.Fatalf("no record with key id %s", kid)
	return nil
}

func hostUpdate(t *testing.T, store RecordStore, kid string, mutate func(*Record)) {
	t.Helper()
	r := recordByKid(t, store, kid)
	mutate(r)
	if err := store.Update(context.Background(), r, r.Version); err != nil {
		t.Fatalf("update record: %v", err)
	}
}

// signingKid signs once, waits for the refresh to end and returns the key id.
func signingKid(t *testing.T, m *Manager) string {
	t.Helper()
	signing, err := m.SigningCandidates(context.Background())
	m.settle()
	if err != nil {
		t.Fatalf("signing candidates: %v", err)
	}
	if len(signing) != 1 {
		t.Fatalf("%d signing candidates, want 1", len(signing))
	}
	return signing[0].Credential.Kid
}

// inKeyBubble runs test in parallel with others and with a clock of its own, so
// that a slow machine does not use up the second a caller waits for a refresh.
func inKeyBubble(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	t.Parallel()
	synctest.Test(t, test)
}

// callEvery signs every gap for total and returns the number of failures.
func callEvery(m *Manager, clock *fakeClock, gap, total time.Duration) int {
	failures := 0
	for end := clock.Now().Add(total); clock.Now().Before(end); clock.advance(gap) {
		if _, err := m.SigningCandidates(context.Background()); err != nil {
			failures++
		}
		m.settle()
	}
	return failures
}
