// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// RFC 7009 §2.1: when the hinted store does not hold the token, the
// generator searches the other one as well.

const fallbackPairHandle = "pair-access-handle"

var errLookupFailed = errors.New("store unavailable")

type fallbackStores struct {
	references *storage_impl.ReferenceTokenStore
	refreshes  *storage_impl.RefreshTokenStore
}

func newFallbackStores(t *testing.T) fallbackStores {
	t.Helper()
	return fallbackStores{
		references: storage_impl.NewReferenceTokenStore(),
		refreshes:  storage_impl.NewRefreshTokenStore(),
	}
}

// storeRefresh stores a refresh token under raceHandle for clientId, along
// with a reference token of the same subject and client under another handle.
func (s fallbackStores) storeRefresh(t *testing.T, clientId string) {
	t.Helper()
	ctx := context.Background()
	refresh := storage_models.NewRefreshToken()
	refresh.ClientId = clientId
	refresh.Subject = raceSubject()
	refresh.CreationTime = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	refresh.Lifetime = 3600
	if err := s.refreshes.StoreRefreshToken(ctx, raceHandle, refresh); err != nil {
		t.Fatalf("store refresh token: %v", err)
	}
	pair := raceReferenceToken()
	pair.ClientId = clientId
	if err := s.references.StoreReferenceToken(ctx, fallbackPairHandle, pair); err != nil {
		t.Fatalf("store pair reference token: %v", err)
	}
}

// storeReference stores a reference token under raceHandle for clientId.
func (s fallbackStores) storeReference(t *testing.T, clientId string) {
	t.Helper()
	token := raceReferenceToken()
	token.ClientId = clientId
	if err := s.references.StoreReferenceToken(context.Background(), raceHandle, token); err != nil {
		t.Fatalf("store reference token: %v", err)
	}
}

func (s fallbackStores) hasRefresh(t *testing.T) bool {
	t.Helper()
	return storeHolds(t, func() error {
		_, err := s.refreshes.GetRefreshToken(context.Background(), raceHandle)
		return err
	})
}

func (s fallbackStores) hasReference(t *testing.T, handle string) bool {
	t.Helper()
	return storeHolds(t, func() error {
		_, err := s.references.GetReferenceToken(context.Background(), handle)
		return err
	})
}

func storeHolds(t *testing.T, get func() error) bool {
	t.Helper()
	err := get()
	if errors.Is(err, storage.ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatalf("store lookup: %v", err)
	}
	return true
}

// failingRefreshTokens fails every refresh token lookup.
type failingRefreshTokens struct {
	*storage_impl.RefreshTokenStore
}

func (failingRefreshTokens) GetRefreshToken(context.Context, string) (*storage_models.RefreshToken, error) {
	return nil, errLookupFailed
}

// failingReferenceTokens fails every reference token lookup.
type failingReferenceTokens struct {
	*storage_impl.ReferenceTokenStore
}

func (failingReferenceTokens) GetReferenceToken(context.Context, string) (*storage_models.Token, error) {
	return nil, errLookupFailed
}

func TestTokenRevocationAccessTokenHintFallsBackToRefreshToken(t *testing.T) {
	t.Parallel()
	stores := newFallbackStores(t)
	stores.storeRefresh(t, raceClientId)
	generator := NewTokenRevocationResponseGenerator(stores.references, stores.refreshes, raceLogger())

	response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsAccessToken))
	if err != nil {
		t.Fatalf("Handle error = %v", err)
	}
	if !response.Success || response.TokenType != wicket.TokenTypeHintsRefreshToken {
		t.Fatalf("response = %+v, want Success as refresh_token", response)
	}
	if stores.hasRefresh(t) {
		t.Fatal("refresh token survived revocation")
	}
	if stores.hasReference(t, fallbackPairHandle) {
		t.Fatal("pair reference token survived the refresh token's revocation")
	}
}

func TestTokenRevocationRefreshTokenHintFallsBackToAccessToken(t *testing.T) {
	t.Parallel()
	stores := newFallbackStores(t)
	stores.storeReference(t, raceClientId)
	generator := NewTokenRevocationResponseGenerator(stores.references, stores.refreshes, raceLogger())

	response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
	if err != nil {
		t.Fatalf("Handle error = %v", err)
	}
	if !response.Success || response.TokenType != wicket.TokenTypeHintsAccessToken {
		t.Fatalf("response = %+v, want Success as access_token", response)
	}
	if stores.hasReference(t, raceHandle) {
		t.Fatal("reference token survived revocation")
	}
}

func TestTokenRevocationFallbackMissesBothStores(t *testing.T) {
	t.Parallel()

	for _, hint := range []string{wicket.TokenTypeHintsAccessToken, wicket.TokenTypeHintsRefreshToken} {
		t.Run(hint, func(t *testing.T) {
			t.Parallel()
			stores := newFallbackStores(t)
			generator := NewTokenRevocationResponseGenerator(stores.references, stores.refreshes, raceLogger())

			response, err := generator.Handle(context.Background(), raceValidationResult(hint))
			if err != nil {
				t.Fatalf("Handle error = %v", err)
			}
			if response.Success || response.TokenType != hint {
				t.Fatalf("response = %+v, want no Success with the hint %q kept", response, hint)
			}
		})
	}
}

// A token of another client found in the hinted store ends the search: it is
// neither revoked nor looked up as the other type.
func TestTokenRevocationOtherClientsTokenInHintedStoreStopsFallback(t *testing.T) {
	t.Parallel()

	t.Run("access_token hint", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		stores.storeReference(t, "other-client")
		generator := NewTokenRevocationResponseGenerator(stores.references, failingRefreshTokens{stores.refreshes}, raceLogger())

		response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsAccessToken))
		if err != nil {
			t.Fatalf("Handle error = %v, want no refresh token lookup", err)
		}
		if !response.Success || response.TokenType != wicket.TokenTypeHintsAccessToken {
			t.Fatalf("response = %+v, want Success as access_token", response)
		}
		if !stores.hasReference(t, raceHandle) {
			t.Fatal("another client's reference token was revoked")
		}
	})

	t.Run("refresh_token hint", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		stores.storeRefresh(t, "other-client")
		generator := NewTokenRevocationResponseGenerator(failingReferenceTokens{stores.references}, stores.refreshes, raceLogger())

		response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
		if err != nil {
			t.Fatalf("Handle error = %v, want no reference token lookup", err)
		}
		if !response.Success || response.TokenType != wicket.TokenTypeHintsRefreshToken {
			t.Fatalf("response = %+v, want Success as refresh_token", response)
		}
		if !stores.hasRefresh(t) || !stores.hasReference(t, fallbackPairHandle) {
			t.Fatal("another client's refresh token or its pair was revoked")
		}
	})
}

func TestTokenRevocationFallbackLookupFailureSurfaces(t *testing.T) {
	t.Parallel()

	t.Run("access_token hint, refresh token store fails", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		generator := NewTokenRevocationResponseGenerator(stores.references, failingRefreshTokens{stores.refreshes}, raceLogger())
		if _, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsAccessToken)); !errors.Is(err, errLookupFailed) {
			t.Fatalf("Handle error = %v, want %v", err, errLookupFailed)
		}
	})

	t.Run("refresh_token hint, reference token store fails", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		generator := NewTokenRevocationResponseGenerator(failingReferenceTokens{stores.references}, stores.refreshes, raceLogger())
		if _, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken)); !errors.Is(err, errLookupFailed) {
			t.Fatalf("Handle error = %v, want %v", err, errLookupFailed)
		}
	})
}

// When the hinted store misses and the other store holds another client's
// token, the token is found as the other type but not revoked.
func TestTokenRevocationFallbackFindsOtherClientsTokenWithoutRevoking(t *testing.T) {
	t.Parallel()

	t.Run("access_token hint, another client's refresh token", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		stores.storeRefresh(t, "other-client")
		generator := NewTokenRevocationResponseGenerator(stores.references, stores.refreshes, raceLogger())

		response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsAccessToken))
		if err != nil {
			t.Fatalf("Handle error = %v", err)
		}
		if !response.Success || response.TokenType != wicket.TokenTypeHintsRefreshToken {
			t.Fatalf("response = %+v, want Success as refresh_token", response)
		}
		if !stores.hasRefresh(t) || !stores.hasReference(t, fallbackPairHandle) {
			t.Fatal("another client's refresh token or its pair was revoked")
		}
	})

	t.Run("refresh_token hint, another client's reference token", func(t *testing.T) {
		t.Parallel()
		stores := newFallbackStores(t)
		stores.storeReference(t, "other-client")
		generator := NewTokenRevocationResponseGenerator(stores.references, stores.refreshes, raceLogger())

		response, err := generator.Handle(context.Background(), raceValidationResult(wicket.TokenTypeHintsRefreshToken))
		if err != nil {
			t.Fatalf("Handle error = %v", err)
		}
		if !response.Success || response.TokenType != wicket.TokenTypeHintsAccessToken {
			t.Fatalf("response = %+v, want Success as access_token", response)
		}
		if !stores.hasReference(t, raceHandle) {
			t.Fatal("another client's reference token was revoked")
		}
	})
}
