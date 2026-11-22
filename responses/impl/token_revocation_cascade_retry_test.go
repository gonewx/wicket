// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

var errCascadeFailed = errors.New("reference token store unavailable")

// failingCascadeReferenceTokens serves the real in-memory store but fails the
// first subject/client batch removal.
type failingCascadeReferenceTokens struct {
	*storage_impl.ReferenceTokenStore
	batchRemoveCalls int
}

func (s *failingCascadeReferenceTokens) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	s.batchRemoveCalls++
	if s.batchRemoveCalls == 1 {
		return errCascadeFailed
	}
	return s.ReferenceTokenStore.RemoveReferenceTokens(ctx, subjectId, clientId)
}

// Revoking a refresh token also removes the reference tokens of the same
// subject and client. If that cascade fails, the refresh token must still be
// stored, so that the client's retry finds it and completes the cascade.
func TestTokenRevocationRefreshTokenCascadeFailureCanBeRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	referenceStore := storage_impl.NewReferenceTokenStore()
	if err := referenceStore.StoreReferenceToken(ctx, "access-handle", raceReferenceToken()); err != nil {
		t.Fatalf("store reference token: %v", err)
	}
	refreshStore := storage_impl.NewRefreshTokenStore()
	refresh := storage_models.NewRefreshToken()
	refresh.ClientId = raceClientId
	refresh.Subject = raceSubject()
	refresh.CreationTime = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	refresh.Lifetime = 3600
	if err := refreshStore.StoreRefreshToken(ctx, raceHandle, refresh); err != nil {
		t.Fatalf("store refresh token: %v", err)
	}

	references := &failingCascadeReferenceTokens{ReferenceTokenStore: referenceStore}
	generator := NewTokenRevocationResponseGenerator(references, refreshStore, raceLogger())

	if _, err := generator.Handle(ctx, raceValidationResult(wicket.TokenTypeHintsRefreshToken)); !errors.Is(err, errCascadeFailed) {
		t.Fatalf("first revocation error = %v, want %v", err, errCascadeFailed)
	}
	if _, err := refreshStore.GetRefreshToken(ctx, raceHandle); err != nil {
		t.Fatalf("refresh token gone after failed cascade: %v", err)
	}

	response, err := generator.Handle(ctx, raceValidationResult(wicket.TokenTypeHintsRefreshToken))
	if err != nil {
		t.Fatalf("retried revocation error = %v", err)
	}
	if response == nil || !response.Success {
		t.Fatalf("retried response = %+v, want Success", response)
	}
	if references.batchRemoveCalls != 2 {
		t.Fatalf("RemoveReferenceTokens calls = %d, want 2", references.batchRemoveCalls)
	}
	if _, err := refreshStore.GetRefreshToken(ctx, raceHandle); err == nil {
		t.Fatal("refresh token survived retried revocation")
	}
	if _, err := referenceStore.GetReferenceToken(ctx, "access-handle"); err == nil {
		t.Fatal("pair reference token survived retried revocation")
	}
}
