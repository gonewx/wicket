// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/test/storeerrecho"
)

// TestStoreErrRedactionMemoryCorsPolicyServiceIsOriginAllowed fails the
// client origin lookup with an echoing error and checks that the origin is
// denied and that the log record carries the store error's type under
// errorType, keeps its origin attribute, and nowhere else carries the echo
// marker or the origin (DW-614).
func TestStoreErrRedactionMemoryCorsPolicyServiceIsOriginAllowed(t *testing.T) {
	t.Parallel()

	const origin = "https://storeerr-origin-3c9d.example"
	lookup := &storeerrecho.ClientOriginLookup{Fail: storeerrecho.All}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	if NewMemoryCorsPolicyService(logger, lookup, nil).IsOriginAllowed(origin) {
		t.Fatal("origin allowed after a failed lookup")
	}
	if failed := lookup.Failed(); len(failed) != 1 || failed[0] != "FindClientsByAllowedOrigin" {
		t.Fatalf("failed = %v, want [FindClientsByAllowedOrigin]", failed)
	}

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("log records = %d, want 1: %s", len(lines), logs.String())
	}
	if leaks := storeerrecho.Leaks(lines[0]); len(leaks) > 0 {
		t.Fatalf("log %s leaks %v", lines[0], leaks)
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatal(err)
	}
	if got := record["errorType"]; got != "*storeerrecho.Error" {
		t.Fatalf("errorType = %v, want *storeerrecho.Error", got)
	}
	if got := record["origin"]; got != origin {
		t.Fatalf("origin = %v, want %s", got, origin)
	}
	if _, ok := record["error"]; ok {
		t.Fatalf("log record still carries error: %s", lines[0])
	}
	for name, value := range record {
		if name == "origin" {
			continue
		}
		if leaks := storeerrecho.Leaks(fmtValue(value), origin); len(leaks) > 0 {
			t.Fatalf("log attribute %s = %v leaks %v", name, value, leaks)
		}
	}
}

func fmtValue(value any) string {
	text, _ := json.Marshal(value)
	return string(text)
}
