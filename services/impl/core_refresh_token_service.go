// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/internal/storeerr"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type RefreshTokenService struct {
	store   storage.RefreshTokenStore
	handles services.HandleGenerationService

	// Consumption of one-time refresh tokens, see SetConsumption and
	// refresh_token_rotation.go. The zero value updates in place.
	consumption services.RefreshTokenConsumption
	// clock also dates refresh token lifetimes, see SetClock and
	// refresh_token_lifetime.go; without it the wall clock is used.
	clock  services.SystemClock
	logger *slog.Logger

	// sessionBound records the issuing browser session on every refresh
	// token created, see SetSessionBinding.
	sessionBound bool
	// onlineSessionBound records the issuing browser session on a refresh
	// token whose scopes do not hold offline_access, see
	// SetOnlineSessionBinding.
	onlineSessionBound bool
}

// SetSessionBinding declares whether a refresh token created from now on
// records the browser session its access token was issued in, so that the
// token can be revoked with that session. Off by default.
func (s *RefreshTokenService) SetSessionBinding(bound bool) {
	s.sessionBound = bound
}

// SetOnlineSessionBinding declares whether a refresh token created from now
// on whose authorized scopes do not hold offline_access records the browser
// session its access token was issued in, so that the token can be revoked
// when that session logs out. A token holding offline_access records its
// session only under SetSessionBinding. Off by default.
func (s *RefreshTokenService) SetOnlineSessionBinding(bound bool) {
	s.onlineSessionBound = bound
}

func NewRefreshTokenService(store storage.RefreshTokenStore, handles services.HandleGenerationService) *RefreshTokenService {
	return &RefreshTokenService{store: store, handles: handles}
}

func (s *RefreshTokenService) CreateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenCreationRequest) (string, error) {
	token := storage_models.NewRefreshToken()
	token.Subject = request.Subject
	token.ClientId = request.Client.ClientId
	token.Description = request.Description
	token.AuthorizedScopes = request.AuthorizedScopes
	token.AuthorizedResourceGaps = request.AuthorizedResourceGaps
	token.SetAccessToken(request.AccessToken, request.RequestedResourceGap)
	now := s.now()
	token.CreationTime = now
	token.Lifetime = refreshTokenLifetime(request.Client, now, now)
	online := !slices.Contains(request.AuthorizedScopes, wicket.StandardScopesOfflineAccess)
	if (s.sessionBound || (s.onlineSessionBound && online)) && request.AccessToken != nil {
		token.SessionId = request.AccessToken.SessionId()
	}
	// The refresh token of a public client is bound to the key of the DPoP
	// proof it was issued with, once and for good: a stolen token cannot be
	// redeemed without that key. A confidential client authenticates every
	// redemption and its refresh token stays unbound.
	if !request.Client.RequireClientSecret {
		token.DPoPKeyThumbprint = dpop.ProofThumbprint(ctx)
	}
	handle, err := s.handles.Generate()
	if err != nil {
		return "", fmt.Errorf("create refresh token: generate handle: %w", err)
	}
	if err := s.store.StoreRefreshToken(ctx, handle, token); err != nil {
		return "", s.storeFailure(ctx, storeerr.Fixed(refreshTokenCreateFailureMessage, err), refreshTokenStoreCategoryCreate, request.Client.ClientId)
	}
	return handle, nil
}

func (s *RefreshTokenService) UpdateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error) {
	// Extended before either path, so that an update in place and a
	// rotation both store the extended lifetime.
	s.extendSlidingLifetime(request)
	if s.rotates(request) {
		return s.rotate(ctx, request)
	}
	expected := 0
	if request.RefreshToken != nil {
		expected = request.RefreshToken.Version
	}
	if request.RefreshToken != nil && request.AccessToken != nil {
		request.RefreshToken.SetAccessToken(request.AccessToken, request.RequestedResourceGap)
	}
	if err := s.store.UpdateRefreshToken(ctx, request.Handle, request.RefreshToken, expected); err != nil {
		if errors.Is(err, storage.ErrVersionConflict) {
			return s.concurrentlyUpdated(ctx, request, expected, storeerr.Fixed(refreshTokenUpdateFailureMessage, err))
		}
		// A record removed since validation (revoked, or removed
		// concurrently) is answered as the rotation answers one removed
		// under it: as already redeemed, which the token endpoint refuses
		// with invalid_grant. The update never recreates the record.
		if errors.Is(err, storage.ErrNotFound) {
			return "", fmt.Errorf("update refresh token: removed since validation: %w", storage.ErrVersionConflict)
		}
		return "", s.storeFailure(ctx, storeerr.Fixed(refreshTokenUpdateFailureMessage, err), refreshTokenStoreCategoryUpdate, refreshTokenRequestClientId(request))
	}
	return request.Handle, nil
}

func (s *RefreshTokenService) ValidateRefreshToken(ctx context.Context, handle string, client *storage_models.Client) *validators_models.TokenValidationResult {
	token, err := s.store.GetRefreshToken(ctx, handle)
	result := validators_models.NewTokenValidationResult()
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			result.Error = fmt.Errorf("refresh token not found: %w", storage.ErrNotFound)
			return result
		}
		clientId := ""
		if client != nil {
			clientId = client.ClientId
		}
		result.Error = s.storeFailure(ctx, storeerr.Fixed(refreshTokenReadFailureMessage, err), refreshTokenStoreCategoryRead, clientId)
		return result
	}
	if token.ConsumedTime != nil {
		result.Error = s.refuseConsumed(ctx, handle, token, client)
		return result
	}
	// A refresh token is bound to the client it was issued to (RFC 6749
	// §6); to any other client it does not exist.
	if client == nil || token.ClientId != client.ClientId {
		result.Error = fmt.Errorf("refresh token issued to another client: %w", storage.ErrNotFound)
		return result
	}
	// Expiry is decided here, not by the store, which returns expired
	// records until the host reclaims them: an expired token does not exist.
	now := s.now()
	backfillRefreshTokenLifetime(token, client, now)
	if refreshTokenExpired(token, now) {
		result.Error = fmt.Errorf("refresh token expired: %w", storage.ErrNotFound)
		return result
	}
	result.RefreshToken = token
	result.Client = client
	result.Subject = token.Subject
	return result
}
