// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// revocationStoreSecret stands for what a store may put in its own error
// text: its connection details.
const revocationStoreSecret = "dsn=postgres://user:hunter2@db/refresh"

// echoingRevocationStoreError is a store error echoing the handle it was
// given and the store's connection details.
type echoingRevocationStoreError struct{ handle string }

func (e *echoingRevocationStoreError) Error() string {
	return "refresh token store: " + revocationStoreSecret + " handle=" + e.handle
}

// faultyRevocationRefreshStore serves the real in-memory store but fails
// GetRefreshToken or RemoveRefreshToken with an error echoing the handle.
type faultyRevocationRefreshStore struct {
	*storage_impl.RefreshTokenStore
	failGet    bool
	failRemove bool
	notFound   bool
}

func (s *faultyRevocationRefreshStore) GetRefreshToken(ctx context.Context, handle string) (*storage_models.RefreshToken, error) {
	if s.notFound {
		return nil, storage.ErrNotFound
	}
	if s.failGet {
		return nil, &echoingRevocationStoreError{handle: handle}
	}
	return s.RefreshTokenStore.GetRefreshToken(ctx, handle)
}

func (s *faultyRevocationRefreshStore) RemoveRefreshToken(ctx context.Context, handle string) error {
	if s.failRemove {
		return &echoingRevocationStoreError{handle: handle}
	}
	return s.RefreshTokenStore.RemoveRefreshToken(ctx, handle)
}

// revocationStoreFixture returns a generator over a refresh token store
// holding a refresh token of raceClientId under raceHandle, logging as JSON
// into the returned buffer.
func revocationStoreFixture(t *testing.T, store *faultyRevocationRefreshStore) (*TokenRevocationResponseGenerator, *bytes.Buffer) {
	t.Helper()
	refresh := storage_models.NewRefreshToken()
	refresh.ClientId = raceClientId
	refresh.Subject = raceSubject()
	refresh.CreationTime = time.Now().UTC()
	refresh.Lifetime = 3600
	if err := store.RefreshTokenStore.StoreRefreshToken(context.Background(), raceHandle, refresh); err != nil {
		t.Fatalf("store refresh token: %v", err)
	}
	var buffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelError}))
	return NewTokenRevocationResponseGenerator(storage_impl.NewReferenceTokenStore(), store, logger), &buffer
}

func requireRevocationRedacted(t *testing.T, err error, message string, log string, category string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	if err.Error() != message {
		t.Fatalf("Error() = %q, want %q", err.Error(), message)
	}
	var echoed *echoingRevocationStoreError
	if !errors.As(err, &echoed) || echoed.handle != raceHandle {
		t.Fatalf("errors.As does not reach the store error: %v", err)
	}
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("a store failure reads as a refusal: %v", err)
	}
	for _, leaked := range []string{revocationStoreSecret, "hunter2", raceHandle} {
		if strings.Contains(err.Error(), leaked) || strings.Contains(log, leaked) {
			t.Fatalf("%q leaked: error %q, log:\n%s", leaked, err.Error(), log)
		}
	}
	lines := strings.Split(strings.TrimSpace(log), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d records, want one:\n%s", len(lines), log)
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatalf("record %q: %v", lines[0], err)
	}
	if len(record) != 6 || record["level"] != "ERROR" || record["msg"] != "Refresh token store failed" ||
		record["category"] != category || record["clientId"] != raceClientId ||
		record["errorType"] != "*impl.echoingRevocationStoreError" {
		t.Fatalf("record = %v, want an Error of category %q for %q naming the error type", record, category, raceClientId)
	}
}

func TestTokenRevocationRefreshStoreErrorsAreRedacted(t *testing.T) {
	t.Parallel()

	t.Run("read", func(t *testing.T) {
		t.Parallel()
		store := &faultyRevocationRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
		generator, buffer := revocationStoreFixture(t, store)
		store.failGet = true
		_, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
		requireRevocationRedacted(t, err, refreshTokenRevocationReadFailureMessage, buffer.String(), "revoke_read")
	})

	t.Run("remove", func(t *testing.T) {
		t.Parallel()
		store := &faultyRevocationRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
		generator, buffer := revocationStoreFixture(t, store)
		store.failRemove = true
		_, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
		requireRevocationRedacted(t, err, refreshTokenRevocationRemoveFailureMessage, buffer.String(), "revoke_remove")
		if _, err := store.RefreshTokenStore.GetRefreshToken(context.Background(), raceHandle); err != nil {
			t.Fatalf("refresh token gone after a failed removal: %v", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		store := &faultyRevocationRefreshStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
		generator, buffer := revocationStoreFixture(t, store)
		store.notFound = true
		response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
		if err != nil {
			t.Fatalf("miss = %v, want no error", err)
		}
		if response == nil || response.Success {
			t.Fatalf("response = %+v, want not found", response)
		}
		if buffer.Len() != 0 {
			t.Fatalf("a miss was logged:\n%s", buffer.String())
		}
	})
}
