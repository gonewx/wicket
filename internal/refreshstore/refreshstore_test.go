// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
)

const message = "look up refresh token: refresh token store read failed"

type echoingError struct{ handle string }

func (e *echoingError) Error() string {
	return "store: dsn=postgres://user:hunter2@db handle=" + e.handle
}

func TestFailureReturnsTheFixedTextWrappingTheCause(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123456789"}
	err := Failure(context.Background(), nil, storeerr.Fixed(message, cause), "revoke_lookup", "client-a")
	if err.Error() != message {
		t.Fatalf("Error() = %q, want %q", err.Error(), message)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("errors.Is does not reach the cause")
	}
	var echoed *echoingError
	if !errors.As(err, &echoed) || echoed != cause {
		t.Fatalf("errors.As does not reach the cause")
	}
	var redacted *Error
	if !errors.As(err, &redacted) {
		t.Fatalf("errors.As does not find *Error")
	}
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("a store failure reads as a refusal: %v", err)
	}
}

func TestFailureRecordsOnlyTheCategoryClientAndType(t *testing.T) {
	t.Parallel()
	for name, clientId := range map[string]string{"with client": "client-a", "without client": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var buffer bytes.Buffer
			cause := &echoingError{handle: "handle-0123456789"}
			_ = Failure(context.Background(), slog.New(slog.NewJSONHandler(&buffer, nil)), storeerr.Fixed(message, cause), "revoke_lookup", clientId)
			log := buffer.String()
			for _, leaked := range []string{"hunter2", "dsn=", cause.handle} {
				if strings.Contains(log, leaked) {
					t.Fatalf("log carries %q:\n%s", leaked, log)
				}
			}
			lines := strings.Split(strings.TrimSpace(log), "\n")
			if len(lines) != 1 {
				t.Fatalf("%d records, want one:\n%s", len(lines), log)
			}
			var record map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
				t.Fatal(err)
			}
			want := []string{"time", "level", "msg", "category", "errorType"}
			if clientId != "" {
				want = append(want, "clientId")
			}
			slices.Sort(want)
			if keys := slices.Sorted(maps.Keys(record)); !slices.Equal(keys, want) {
				t.Fatalf("record keys = %v, want %v", keys, want)
			}
			if record["level"] != "ERROR" || record["msg"] != "Refresh token store failed" ||
				record["category"] != "revoke_lookup" || record["errorType"] != "*refreshstore.echoingError" {
				t.Fatalf("record = %v", record)
			}
			if clientId != "" && record["clientId"] != clientId {
				t.Fatalf("clientId = %v, want %q", record["clientId"], clientId)
			}
		})
	}
}
