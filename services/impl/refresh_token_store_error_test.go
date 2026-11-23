// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// storeSecret stands for what a store may put in its own error text: its
// connection details.
const storeSecret = "dsn=postgres://user:hunter2@db/refresh"

// echoingStoreError is a store error echoing the handle it was given and its
// connection details.
type echoingStoreError struct{ handle string }

func (e *echoingStoreError) Error() string {
	return "refresh token store: " + storeSecret + " handle=" + e.handle
}

// redactionLogged returns a service over a fresh rotation store holding a
// refresh token of client under handle, logging as JSON into the returned
// buffer.
func redactionLogged(t *testing.T, consumption services.RefreshTokenConsumption, handle string, client *models.Client) (*rotationStore, *RefreshTokenService, *bytes.Buffer) {
	t.Helper()
	var buffer bytes.Buffer
	store := newRotationStore()
	issueRefreshToken(t, store, handle, client)
	service := NewRefreshTokenService(store, NewHandleGenerationService())
	service.SetConsumption(consumption, consumptionClock{}, slog.New(slog.NewJSONHandler(&buffer, nil)))
	return store, service, &buffer
}

// requireRedacted checks that err is the fixed text message wrapping cause,
// and that the log holds a single Error record with only the category, the
// client id and the error type, and nowhere the store's text or a handle.
func requireRedacted(t *testing.T, err error, cause *echoingStoreError, message string, log string, category string, clientId string, handles ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	if err.Error() != message {
		t.Fatalf("Error() = %q, want %q", err.Error(), message)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("errors.Is does not reach the store error: %v", err)
	}
	var echoed *echoingStoreError
	if !errors.As(err, &echoed) || echoed != cause {
		t.Fatalf("errors.As does not reach the store error: %v", err)
	}
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("a store failure reads as a refused token: %v", err)
	}
	for _, leaked := range append([]string{storeSecret, "hunter2", cause.handle}, handles...) {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("Error() carries %q: %q", leaked, err.Error())
		}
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
		t.Fatalf("record %q: %v", lines[0], err)
	}
	wantKeys := []string{"time", "level", "msg", "category", "errorType"}
	if clientId != "" {
		wantKeys = append(wantKeys, "clientId")
	}
	keys := slices.Sorted(maps.Keys(record))
	slices.Sort(wantKeys)
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("record keys = %v, want %v", keys, wantKeys)
	}
	if record["level"] != "ERROR" || record["category"] != category || record["errorType"] != "*impl.echoingStoreError" {
		t.Fatalf("record = %v, want an Error of category %q naming the error type", record, category)
	}
	if clientId != "" && record["clientId"] != clientId {
		t.Fatalf("record clientId = %v, want %q", record["clientId"], clientId)
	}
}

func TestRefreshTokenStoreErrorsAreRedacted(t *testing.T) {
	t.Parallel()
	oneTime := consumptionClient("client-a", wicket.TokenUsageOneTimeOnly)
	reuse := consumptionClient("client-r", wicket.TokenUsageReUse)
	const redeemed = "handle-redeemed-0123456789"

	t.Run("read", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenMarkedOnRedemption, redeemed, oneTime)
		cause := &echoingStoreError{handle: redeemed}
		store.setFault(func(s *rotationStore) { s.getFault[redeemed] = cause })
		result := service.ValidateRefreshToken(holderContext, redeemed, oneTime)
		requireRedacted(t, result.Error, cause, refreshTokenReadFailureMessage, buffer.String(), "read", "client-a")
	})

	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenMarkedOnRedemption, redeemed, oneTime)
		successor := requireIssued(t, service, redeemed, oneTime)
		cause := &echoingStoreError{handle: successor}
		store.setFault(func(s *rotationStore) { s.getFault[successor] = cause })
		result := service.ValidateRefreshToken(holderContext, redeemed, oneTime)
		requireRedacted(t, result.Error, cause, refreshTokenRevokeFailureMessage, buffer.String(), "revoke", "client-a", redeemed)
	})

	t.Run("store successor", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenMarkedOnRedemption, redeemed, oneTime)
		cause := &echoingStoreError{handle: redeemed}
		store.setFault(func(s *rotationStore) { s.storeErr = cause })
		_, outcome, err := redeem(t, service, redeemed, oneTime)
		if outcome != outcomeServerError {
			t.Fatalf("outcome %s, want %s", outcome, outcomeServerError)
		}
		requireRedacted(t, err, cause, refreshTokenStoreSuccessorFailureMessage, buffer.String(), "store_successor", "client-a")
	})

	t.Run("consume redeemed", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenRemovedOnRedemption, redeemed, oneTime)
		cause := &echoingStoreError{handle: redeemed}
		store.setFault(func(s *rotationStore) { s.updateErr = cause })
		_, outcome, err := redeem(t, service, redeemed, oneTime)
		if outcome != outcomeServerError {
			t.Fatalf("outcome %s, want %s", outcome, outcomeServerError)
		}
		requireRedacted(t, err, cause, refreshTokenConsumeRedeemedFailureMessage, buffer.String(), "consume_redeemed", "client-a", store.storedHandles()...)
		store.setFault(func(s *rotationStore) { s.updateErr = nil })
		for _, handle := range store.storedHandles()[1:] {
			if _, err := store.GetRefreshToken(context.Background(), handle); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("successor left behind: %v", err)
			}
		}
	})

	t.Run("update in place", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenMarkedOnRedemption, redeemed, reuse)
		cause := &echoingStoreError{handle: redeemed}
		store.setFault(func(s *rotationStore) { s.updateErr = cause })
		_, outcome, err := redeem(t, service, redeemed, reuse)
		if outcome != outcomeServerError {
			t.Fatalf("outcome %s, want %s", outcome, outcomeServerError)
		}
		requireRedacted(t, err, cause, refreshTokenUpdateFailureMessage, buffer.String(), "update", "client-r")
	})

	t.Run("read without a client", func(t *testing.T) {
		t.Parallel()
		store, service, buffer := redactionLogged(t, services.RefreshTokenMarkedOnRedemption, redeemed, oneTime)
		cause := &echoingStoreError{handle: redeemed}
		store.setFault(func(s *rotationStore) { s.getFault[redeemed] = cause })
		result := service.ValidateRefreshToken(holderContext, redeemed, nil)
		requireRedacted(t, result.Error, cause, refreshTokenReadFailureMessage, buffer.String(), "read", "")
	})
}

// issuanceFailingStore fails every store call with an error echoing the
// handle it was given and its connection details, and records that handle.
type issuanceFailingStore struct {
	*rotationStore

	mu    sync.Mutex
	cause *echoingStoreError
}

func (s *issuanceFailingStore) StoreRefreshToken(_ context.Context, handle string, _ *models.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cause = &echoingStoreError{handle: handle}
	return s.cause
}

func (s *issuanceFailingStore) failure() *echoingStoreError {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cause
}

// The store failure of CreateRefreshToken is redacted as the validation and
// redemption ones are, with or without a logger.
func TestRefreshTokenCreationStoreErrorIsRedacted(t *testing.T) {
	t.Parallel()
	client := consumptionClient("client-c", wicket.TokenUsageOneTimeOnly)

	t.Run("logged", func(t *testing.T) {
		t.Parallel()
		var buffer bytes.Buffer
		store := &issuanceFailingStore{rotationStore: newRotationStore()}
		service := NewRefreshTokenService(store, NewHandleGenerationService())
		service.SetConsumption(services.RefreshTokenMarkedOnRedemption, consumptionClock{}, slog.New(slog.NewJSONHandler(&buffer, nil)))
		handle, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{Client: client})
		if handle != "" {
			t.Fatalf("handle %q returned for a failed store call", handle)
		}
		cause := store.failure()
		if cause == nil || cause.handle == "" {
			t.Fatal("the store was not called")
		}
		requireRedacted(t, err, cause, refreshTokenCreateFailureMessage, buffer.String(), "create", "client-c", cause.handle)
	})

	t.Run("without logger", func(t *testing.T) {
		t.Parallel()
		store := &issuanceFailingStore{rotationStore: newRotationStore()}
		service := NewRefreshTokenService(store, NewHandleGenerationService())
		_, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{Client: client})
		cause := store.failure()
		if err == nil || err.Error() != refreshTokenCreateFailureMessage || !errors.Is(err, cause) {
			t.Fatalf("creation failure = %v, want the fixed text wrapping the store error", err)
		}
	})
}

// Without a logger the store failures are still redacted, and nothing panics.
func TestRefreshTokenStoreErrorsWithoutLogger(t *testing.T) {
	t.Parallel()
	const handle = "handle-0123456789"
	client := consumptionClient("client-a", wicket.TokenUsageOneTimeOnly)

	store := newRotationStore()
	issueRefreshToken(t, store, handle, client)
	cause := &echoingStoreError{handle: handle}
	store.setFault(func(s *rotationStore) { s.getFault[handle] = cause })
	unconfigured := NewRefreshTokenService(store, NewHandleGenerationService())
	result := unconfigured.ValidateRefreshToken(context.Background(), handle, client)
	if result.Error == nil || result.Error.Error() != refreshTokenReadFailureMessage || !errors.Is(result.Error, cause) {
		t.Fatalf("read failure = %v, want the fixed text wrapping the store error", result.Error)
	}

	store.setFault(func(s *rotationStore) { delete(s.getFault, handle); s.storeErr = cause })
	service := consumptionService(store, services.RefreshTokenMarkedOnRedemption)
	_, _, err := redeem(t, service, handle, client)
	if err == nil || err.Error() != refreshTokenStoreSuccessorFailureMessage || !errors.Is(err, cause) {
		t.Fatalf("rotation failure = %v, want the fixed text wrapping the store error", err)
	}
}

// The refused outcomes keep their texts and do not go through the redacted
// error.
func TestRefreshTokenRefusalsKeepTheirTexts(t *testing.T) {
	t.Parallel()
	client := consumptionClient("client-a", wicket.TokenUsageOneTimeOnly)

	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		service := consumptionService(newRotationStore(), services.RefreshTokenMarkedOnRedemption)
		result := service.ValidateRefreshToken(context.Background(), "missing", client)
		requireRefusalText(t, result.Error, "refresh token not found: "+storage.ErrNotFound.Error(), storage.ErrNotFound)
	})

	t.Run("removed before the update in place", func(t *testing.T) {
		t.Parallel()
		service := NewRefreshTokenService(sentinelRefreshStore{}, nil)
		_, err := service.UpdateRefreshToken(context.Background(), reuseUpdateRequest("gone", 1))
		requireRefusalText(t, err, "update refresh token: removed since validation: "+storage.ErrVersionConflict.Error(), storage.ErrVersionConflict)
	})

	t.Run("rotation conflict", func(t *testing.T) {
		t.Parallel()
		store := newRotationStore()
		issueRefreshToken(t, store, "R", client)
		service := consumptionService(store, services.RefreshTokenMarkedOnRedemption)
		store.setFault(func(s *rotationStore) { s.updateErr = storage.ErrVersionConflict })
		_, _, err := redeem(t, service, "R", client)
		requireRefusalText(t, err, "rotate refresh token: already redeemed: "+storage.ErrVersionConflict.Error(), storage.ErrVersionConflict)
	})
}

func requireRefusalText(t *testing.T, err error, want string, sentinel error) {
	t.Helper()
	if err == nil || err.Error() != want || !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %q wrapping %v", err, want, sentinel)
	}
	var storeErr *refreshTokenStoreError
	if errors.As(err, &storeErr) {
		t.Fatalf("a refusal went through the redacted store error: %v", err)
	}
}
