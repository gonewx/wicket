// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/internal/handlekey"
	"github.com/gonewx/wicket/internal/storeerr"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// maxConflictRereads bounds how often the revocation walk re-reads one
// handle whose record has not moved on although its versioned write was
// refused. Such a store is faulty, and the walk fails rather than report a
// revocation it did not make. A record that has moved on was updated
// concurrently, as a token that keeps its handle is by every redemption:
// the walk then tries again until its time is up.
const maxConflictRereads = 8

// A revocation set off by a replayed token goes on when the caller is gone or
// its deadline has passed, within these limits of its own.
const (
	// replayRevocationTimeout bounds one walk down the links.
	replayRevocationTimeout = 10 * time.Second
	// replayRecordTimeout bounds the write to the replayed record after it.
	replayRecordTimeout = 2 * time.Second
)

// Before the walk tries a record again after a version conflict it pauses for
// a random time between these two, so that it does not spin on a store that
// answers at once.
const (
	minConflictPause = time.Millisecond
	maxConflictPause = 5 * time.Millisecond
)

// pauseAfterConflict waits before another attempt, or until ctx is done.
func pauseAfterConflict(ctx context.Context) {
	timer := time.NewTimer(minConflictPause + rand.N(maxConflictPause-minConflictPause+1))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// SetConsumption declares what happens to a one-time refresh token once it
// has been redeemed, together with the clock that stamps the consumption and
// an optional logger for cleanup failures. The clock is also used to revoke
// the successors of a replayed token, whatever the consumption. It panics on
// an undeclared consumption or a nil clock.
func (s *RefreshTokenService) SetConsumption(consumption services.RefreshTokenConsumption, clock services.SystemClock, logger *slog.Logger) {
	if !consumption.Valid() {
		panic(fmt.Sprintf("refresh token consumption: undeclared value %d", int(consumption)))
	}
	if clock == nil {
		panic("refresh token consumption: clock is required")
	}
	s.consumption = consumption
	s.clock = clock
	s.logger = logger
}

// rotates reports whether the redemption described by request issues a new
// handle: only a one-time refresh token does, and only while a consumption
// that rotates is declared.
func (s *RefreshTokenService) rotates(request *responses_models.RefreshTokenUpdateRequest) bool {
	return s.consumption.Rotates() &&
		s.clock != nil &&
		request.RefreshToken != nil &&
		request.Client != nil &&
		request.Client.RefreshTokenUsage == wicket.TokenUsageOneTimeOnly
}

// rotate stores the successor first and consumes the redeemed record second,
// under the version the redemption read. A store failure therefore leaves the
// redeemed token untouched, and of concurrent redemptions exactly one
// consumes it; every other one removes the successor it stored and fails
// with storage.ErrVersionConflict.
func (s *RefreshTokenService) rotate(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error) {
	redeemed := request.RefreshToken
	expected := redeemed.Version
	if request.AccessToken != nil {
		redeemed.SetAccessToken(request.AccessToken, request.RequestedResourceGap)
	}

	handle, err := s.handles.Generate()
	if err != nil {
		return "", fmt.Errorf("rotate refresh token: generate handle: %w", err)
	}
	if err := s.store.StoreRefreshToken(ctx, handle, successorOf(redeemed)); err != nil {
		return "", s.storeFailure(ctx, storeerr.Fixed(refreshTokenStoreSuccessorFailureMessage, err), refreshTokenStoreCategoryStoreSuccessor, refreshTokenRequestClientId(request))
	}

	consumed := *redeemed
	now := s.clock.Now()
	consumed.ConsumedTime = &now
	consumed.RotatedTo = ""
	if s.consumption == services.RefreshTokenMarkedOnRedemption {
		consumed.RotatedTo = handlekey.RefreshTokenLink(s.store, handle)
	}
	if err := s.store.UpdateRefreshToken(ctx, request.Handle, &consumed, expected); err != nil {
		if !errors.Is(err, storage.ErrVersionConflict) && !errors.Is(err, storage.ErrNotFound) &&
			s.consumedInto(ctx, request.Handle, consumed.RotatedTo) {
			// The store reported a failure for a write it applied: the
			// redeemed token now links to the successor, so the successor
			// is the client's only valid token and is answered.
			if s.logger != nil {
				s.logger.Warn("Refresh token store reported a failure for a consumption it applied; answering the successor",
					storeerr.Attr(err),
				)
			}
			return handle, nil
		}
		s.removeQuietly(ctx, handle, "successor")
		// A concurrent redemption that removed the record has consumed it
		// as surely as one that updated it.
		if errors.Is(err, storage.ErrVersionConflict) || errors.Is(err, storage.ErrNotFound) {
			return "", fmt.Errorf("rotate refresh token: already redeemed: %w", storage.ErrVersionConflict)
		}
		return "", s.storeFailure(ctx, storeerr.Fixed(refreshTokenConsumeRedeemedFailureMessage, err), refreshTokenStoreCategoryConsumeRedeemed, refreshTokenRequestClientId(request))
	}
	if s.consumption == services.RefreshTokenRemovedOnRedemption {
		// A failure leaves a record marked as consumed, which is refused
		// all the same.
		s.removeQuietly(ctx, request.Handle, "redeemed")
	}
	return handle, nil
}

// consumedInto reports whether the record under handle is consumed with a
// successor as its link, which only the redemption that stored that token
// writes. The link may have been migrated to the hashed key since.
// Only a marking consumption writes the link; under a removing one the
// record cannot be told apart from one consumed by a concurrent redemption,
// so it reports false.
func (s *RefreshTokenService) consumedInto(ctx context.Context, handle string, successor string) bool {
	if successor == "" {
		return false
	}
	token, err := s.store.GetRefreshToken(ctx, handle)
	return err == nil && token.ConsumedTime != nil && token.RotatedTo != "" &&
		handlekey.SameRefreshToken(token.RotatedTo) == handlekey.SameRefreshToken(successor)
}

// successorOf returns the record stored under a new handle: everything the
// redeemed token authorizes, its creation time and lifetime and its proof
// binding, but neither the consumption, the link nor the version. Under
// absolute expiration rotation does not extend the lifetime; under sliding
// expiration the redeemed token already carries the extended lifetime (see
// extendSlidingLifetime), which the successor and the consumed record share.
func successorOf(redeemed *storage_models.RefreshToken) *storage_models.RefreshToken {
	successor := *redeemed
	successor.AccessTokens = maps.Clone(redeemed.AccessTokens)
	if successor.AccessTokens == nil {
		successor.AccessTokens = map[string]*storage_models.Token{}
	}
	successor.AuthorizedScopes = slices.Clone(redeemed.AuthorizedScopes)
	successor.AuthorizedResourceGaps = slices.Clone(redeemed.AuthorizedResourceGaps)
	successor.ConsumedTime = nil
	successor.RotatedTo = ""
	successor.Version = 0
	return &successor
}

// revocationEnd is how the revocation of a replayed token's chain ended, as the
// warning about the replay words it.
type revocationEnd string

const (
	revocationRevoked  revocationEnd = "the refresh tokens issued after it are revoked"
	revocationNotFound revocationEnd = "a refresh token issued after it was not found, so this attempt revoked none"
	revocationNoneLeft revocationEnd = "its links lead to no valid refresh token"
)

// refuseConsumed answers the presentation of a consumed refresh token. When
// the client it was issued to presents it, the token is taken as replayed and
// the refresh tokens still valid down its link are revoked first. A token
// bound to a DPoP key revokes only when presented with a proof of that key:
// whoever holds the token without the key cannot revoke the chain of the
// client holding it. The result wraps storage.ErrNotFound, so the token
// endpoint answers invalid_grant, unless the revocation failed on the store or
// ran out of time: that error does not wrap it, and presenting the token again
// goes on where the walk stopped. Once revoked, the replayed token is
// unlinked, so presenting it again is refused without a second walk.
//
// The revocation runs within the call but does not end with ctx: whoever
// replays a token could otherwise keep its successors valid by hanging up.
func (s *RefreshTokenService) refuseConsumed(ctx context.Context, handle string, token *storage_models.RefreshToken, client *storage_models.Client) error {
	if client != nil && client.ClientId == token.ClientId && token.RotatedTo != "" && s.clock != nil &&
		(token.DPoPKeyThumbprint == "" || dpop.ProofThumbprint(ctx) == token.DPoPKeyThumbprint) {
		detached := context.WithoutCancel(ctx)
		walk, cancel := context.WithTimeout(detached, replayRevocationTimeout)
		end, reached, err := s.revokeFrom(walk, handle, token.RotatedTo)
		cancel()
		if err != nil {
			s.keepProgress(detached, handle, token, reached)
			return s.storeFailure(detached, storeerr.Fixed(refreshTokenRevokeFailureMessage, err), refreshTokenStoreCategoryRevoke, token.ClientId)
		}
		if s.logger != nil {
			attributes := []any{slog.String("clientId", token.ClientId)}
			if token.SessionId != "" {
				attributes = append(attributes, slog.String("sessionIdPrefix", sessionIdPrefix(token.SessionId)))
			}
			s.logger.Warn("Consumed refresh token presented again by its client; "+string(end), attributes...)
		}
		s.unlinkReplayed(detached, handle, token)
	}
	return fmt.Errorf("refresh token already consumed: %w", storage.ErrNotFound)
}

// unlinkReplayed drops the link of a replayed token once the tokens down it
// are revoked, so that presenting it again is refused without walking the
// chain a second time. The link is only a shortcut at this point: a failed
// write is logged, a lost race (another replay unlinked or removed it) is not.
func (s *RefreshTokenService) unlinkReplayed(ctx context.Context, handle string, token *storage_models.RefreshToken) {
	if err := s.relink(ctx, handle, token, ""); err != nil && s.logger != nil {
		s.logger.Warn("Replayed refresh token could not be unlinked after revocation",
			storeerr.Attr(err),
		)
	}
}

// keepProgress links a replayed token to the record an unfinished walk
// reached, so that presenting it again goes on from there. Every record
// before that one is consumed, which never changes back, so none still valid
// is skipped. The link is taken over as the walk found it.
func (s *RefreshTokenService) keepProgress(ctx context.Context, handle string, token *storage_models.RefreshToken, reached string) {
	if reached == token.RotatedTo {
		return
	}
	if err := s.relink(ctx, handle, token, reached); err != nil && s.logger != nil {
		s.logger.Warn("Progress of an incomplete refresh token revocation could not be stored",
			storeerr.Attr(err),
		)
	}
}

// relink writes link to a replayed record. Losing to another replay of the
// same token, or to its removal, is not an error.
func (s *RefreshTokenService) relink(ctx context.Context, handle string, token *storage_models.RefreshToken, link string) error {
	ctx, cancel := context.WithTimeout(ctx, replayRecordTimeout)
	defer cancel()
	relinked := *token
	relinked.RotatedTo = link
	err := s.store.UpdateRefreshToken(ctx, handle, &relinked, token.Version)
	if err == nil || errors.Is(err, storage.ErrVersionConflict) || errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	return storeerr.Wrap("link replayed refresh token", err)
}

// revokeFrom walks the links from the replayed token (under replayed) starting
// at link and marks the first refresh token still valid as consumed,
// without a successor. Marking rather than removing goes through the version
// check, so a redemption racing the revocation either loses or is seen and
// walked past. A missing record ends the walk, which the result tells apart
// from a revocation; any other store error is returned redacted to its Go
// type, never as a missing record. The walk also fails once ctx is done. The
// second result is the link the walk ended at.
func (s *RefreshTokenService) revokeFrom(ctx context.Context, replayed string, link string) (revocationEnd, string, error) {
	// The walk has no length limit, since a legitimate chain grows by one
	// link per redemption for the whole lifetime of the token. Only a cycle,
	// which a faulty store could hold, would make it endless; every record
	// on a cycle is consumed, so reaching a token walked past again leaves
	// nothing to revoke. A chain can hold links of both forms, the handle and
	// the hashed key, also to one token.
	linked := handlekey.LinkedRefreshTokens(s.store)
	walked := map[string]struct{}{handlekey.SameRefreshToken(replayed): {}}
	// conflicts counts the writes in a row refused at version refused.
	conflicts, refused := 0, 0
	for link != "" {
		// A store may not look at ctx.
		if err := ctx.Err(); err != nil {
			return "", link, storeerr.Wrap("revoke refresh token", err)
		}
		if _, seen := walked[handlekey.SameRefreshToken(link)]; seen {
			if s.logger != nil {
				s.logger.Warn("Refresh token revocation stopped at a cycle in the rotation links")
			}
			return revocationNoneLeft, link, nil
		}
		token, err := linked.GetRefreshToken(ctx, link)
		if errors.Is(err, storage.ErrNotFound) {
			return revocationNotFound, link, nil
		}
		if err != nil {
			return "", link, storeerr.Wrap("read refresh token", err)
		}
		if token.ConsumedTime != nil {
			walked[handlekey.SameRefreshToken(link)] = struct{}{}
			link = token.RotatedTo
			conflicts = 0
			continue
		}
		version := token.Version
		if version != refused {
			conflicts = 0
		}
		now := s.clock.Now()
		token.ConsumedTime = &now
		token.RotatedTo = ""
		err = linked.UpdateRefreshToken(ctx, link, token, version)
		switch {
		case err == nil:
			return revocationRevoked, link, nil
		case errors.Is(err, storage.ErrNotFound):
			return revocationNotFound, link, nil
		case errors.Is(err, storage.ErrVersionConflict):
			// Redeemed or revoked meanwhile: read the same record again.
			refused = version
			conflicts++
			if conflicts >= maxConflictRereads {
				return "", link, fmt.Errorf("refresh token store kept reporting version conflicts after %d attempts", conflicts)
			}
			pauseAfterConflict(ctx)
			continue
		default:
			return "", link, storeerr.Wrap("revoke refresh token", err)
		}
	}
	return revocationNoneLeft, link, nil
}

// removeQuietly removes the refresh token stored under handle; a failure is
// only logged, without the handle.
func (s *RefreshTokenService) removeQuietly(ctx context.Context, handle string, role string) {
	if err := s.store.RemoveRefreshToken(ctx, handle); err != nil && s.logger != nil {
		s.logger.Warn("Refresh token could not be removed after rotation",
			slog.String("token", role),
			storeerr.Attr(err),
		)
	}
}
