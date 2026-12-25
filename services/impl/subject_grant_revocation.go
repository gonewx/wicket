// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
)

const (
	// maxRefreshTokenRounds bounds how often one revocation asks for the
	// removal of the refresh tokens.
	maxRefreshTokenRounds = 8
	// settledRefreshTokenRounds is the number of consecutive rounds that must
	// remove nothing. One is not enough: when a redeemed record is removed
	// right away, a store that does not see what is written while it removes
	// finds neither that record nor its successor in the round a renewal
	// crosses.
	settledRefreshTokenRounds = 2
)

var (
	errStoreNotConfigured = errors.New("store is not configured")
	errRemovalUnsettled   = errors.New("removal did not settle")
)

// PersistedGrantService removes what a user granted, for every client or for
// one: user consents, authorization codes, device codes, backchannel
// authentication (CIBA) requests, refresh tokens, reference tokens and
// persisted grants, in that order. The order matters:
//
//   - consents go first, as a remembered consent lets a silent authorization
//     request obtain a new code;
//   - unredeemed codes and CIBA requests go before the tokens they yield on
//     redemption;
//   - refresh tokens go before reference tokens. A renewal stores its
//     reference token before it updates the refresh token, so one that
//     completes before the refresh tokens are removed has its reference token
//     removed afterwards, and one that does not is refused.
type PersistedGrantService struct {
	codes     storage.AuthorizationCodeStore
	devices   storage.DeviceFlowStore
	requests  storage.BackchannelAuthenticationRequestStore
	refresh   storage.RefreshTokenStore
	reference storage.ReferenceTokenStore
	consents  storage.UserConsentStore
	persisted storage.PersistedGrantStore
	logger    *slog.Logger
}

// NewPersistedGrantService returns a service over the given stores. A nil
// store is not skipped: every revocation then removes from the others and
// reports the missing one as a failure, since its grants stay valid. A nil
// logger logs nothing.
func NewPersistedGrantService(
	codes storage.AuthorizationCodeStore,
	devices storage.DeviceFlowStore,
	requests storage.BackchannelAuthenticationRequestStore,
	refresh storage.RefreshTokenStore,
	reference storage.ReferenceTokenStore,
	consents storage.UserConsentStore,
	persisted storage.PersistedGrantStore,
	logger *slog.Logger,
) *PersistedGrantService {
	return &PersistedGrantService{codes: codes, devices: devices, requests: requests, refresh: refresh, reference: reference, consents: consents, persisted: persisted, logger: logger}
}

// RemoveAllGrantsAsync removes the grants of subjectId, only those for
// clientId when it is not empty. See services.PersistedGrantService for the
// arguments, for what the removal does not reach and for retrying. The
// returned error carries one line per failing store naming the store and only
// the type of its error, whose text may repeat identifiers or handles; it
// unwraps to each store's error.
func (s *PersistedGrantService) RemoveAllGrantsAsync(ctx context.Context, subjectId, clientId, sessionId string) error {
	if subjectId == "" || sessionId != "" {
		return services.ErrInvalidRevocationScope
	}

	// A caller that goes away must not leave the revocation half done: the
	// removals keep the request's values but not its cancellation.
	ctx = context.WithoutCancel(ctx)

	var errs []error
	var failures []string
	attrs := []any{slog.String("subjectId", subjectId)}
	if clientId != "" {
		attrs = append(attrs, slog.String("client_id", clientId))
	}
	record := func(store string, err error) {
		if err == nil {
			return
		}
		errs = append(errs, err)
		failures = append(failures, revocationFailure(store, err))
	}

	consents, err := s.removeConsents(ctx, subjectId, clientId)
	record("user consents", err)
	codes, err := s.removeCodes(ctx, subjectId, clientId)
	record("authorization codes", err)
	devices, err := s.removeDeviceCodes(ctx, subjectId, clientId)
	record("device codes", err)
	requests, err := s.removeBackchannelRequests(ctx, subjectId, clientId)
	record("backchannel authentication requests", err)
	refresh, err := s.removeRefreshTokens(ctx, subjectId, clientId)
	record("refresh tokens", err)
	reference, err := s.removeReferenceTokens(ctx, subjectId, clientId)
	record("reference tokens", err)
	record("persisted grants", s.removePersistedGrants(ctx, subjectId, clientId))

	err = errors.Join(errs...)
	if s.logger == nil {
		return err
	}
	// The ports do not report how many consents and reference tokens they
	// remove for one client.
	if clientId == "" {
		attrs = append(attrs, slog.Int("userConsents", consents))
	}
	attrs = append(attrs,
		slog.Int("authorizationCodes", codes),
		slog.Int("deviceCodes", devices),
		slog.Int("backchannelAuthenticationRequests", requests),
		slog.Int("refreshTokens", refresh),
	)
	if clientId == "" {
		attrs = append(attrs, slog.Int("referenceTokens", reference))
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "Revoking the grants of a subject failed",
			append(attrs, slog.String("failures", strings.Join(failures, ", ")))...)
		return err
	}
	s.logger.InfoContext(ctx, "Revoked the grants of a subject", attrs...)
	return nil
}

// revocationFailure is how the log names the failure of store: without the
// text of a store's error, which may repeat identifiers or handles.
func revocationFailure(store string, err error) string {
	switch {
	case errors.Is(err, errStoreNotConfigured):
		return store + " (not configured)"
	case errors.Is(err, errRemovalUnsettled):
		return store + " (did not settle)"
	default:
		return fmt.Sprintf("%s (%s)", store, storeerr.Type(err))
	}
}

// Each method below removes the grants of subjectId from one store, for
// clientId only when it is not empty. It returns how many the store reports,
// -1 when there is no store, and an error that starts with the store's name.

func (s *PersistedGrantService) removeConsents(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.consents == nil {
		return -1, fmt.Errorf("user consents: %w", errStoreNotConfigured)
	}
	if clientId != "" {
		err := s.consents.RemoveUserConsent(ctx, subjectId, clientId)
		return 0, storeerr.Wrap("user consents", err)
	}
	n, err := s.consents.RemoveUserConsentsBySubject(ctx, subjectId)
	return n, storeerr.Wrap("user consents", err)
}

func (s *PersistedGrantService) removeCodes(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.codes == nil {
		return -1, fmt.Errorf("authorization codes: %w", errStoreNotConfigured)
	}
	if clientId != "" {
		n, err := s.codes.RemoveAuthorizationCodesBySubjectAndClient(ctx, subjectId, clientId)
		return n, storeerr.Wrap("authorization codes", err)
	}
	n, err := s.codes.RemoveAuthorizationCodesBySubject(ctx, subjectId)
	return n, storeerr.Wrap("authorization codes", err)
}

func (s *PersistedGrantService) removeDeviceCodes(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.devices == nil {
		return -1, fmt.Errorf("device codes: %w", errStoreNotConfigured)
	}
	if clientId != "" {
		n, err := s.devices.RemoveDeviceCodesBySubjectAndClient(ctx, subjectId, clientId)
		return n, storeerr.Wrap("device codes", err)
	}
	n, err := s.devices.RemoveDeviceCodesBySubject(ctx, subjectId)
	return n, storeerr.Wrap("device codes", err)
}

// removeBackchannelRequests removes the requests once: approving, polling and
// redeeming a request update the same record, so none has a successor that a
// single round could miss.
func (s *PersistedGrantService) removeBackchannelRequests(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.requests == nil {
		return -1, fmt.Errorf("backchannel authentication requests: %w", errStoreNotConfigured)
	}
	if clientId != "" {
		n, err := s.requests.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx, subjectId, clientId)
		return n, storeerr.Wrap("backchannel authentication requests", err)
	}
	n, err := s.requests.RemoveBackchannelAuthenticationRequestsBySubject(ctx, subjectId)
	return n, storeerr.Wrap("backchannel authentication requests", err)
}

// removeRefreshTokens repeats the removal until settledRefreshTokenRounds
// consecutive rounds found nothing, so that a successor stored while a round
// ran is removed by a later one. The count is the sum of all rounds.
func (s *PersistedGrantService) removeRefreshTokens(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.refresh == nil {
		return -1, fmt.Errorf("refresh tokens: %w", errStoreNotConfigured)
	}
	removed, empty := 0, 0
	for range maxRefreshTokenRounds {
		n, err := s.removeRefreshTokensOnce(ctx, subjectId, clientId)
		removed += n
		if err != nil {
			return removed, err
		}
		if n != 0 {
			empty = 0
			continue
		}
		empty++
		if empty == settledRefreshTokenRounds {
			return removed, nil
		}
	}
	return removed, fmt.Errorf("refresh tokens: %w", errRemovalUnsettled)
}

func (s *PersistedGrantService) removeRefreshTokensOnce(ctx context.Context, subjectId, clientId string) (int, error) {
	if clientId != "" {
		n, err := s.refresh.RemoveRefreshTokensBySubjectAndClient(ctx, subjectId, clientId)
		return n, storeerr.Wrap("refresh tokens", err)
	}
	n, err := s.refresh.RemoveRefreshTokensBySubject(ctx, subjectId)
	return n, storeerr.Wrap("refresh tokens", err)
}

func (s *PersistedGrantService) removeReferenceTokens(ctx context.Context, subjectId, clientId string) (int, error) {
	if s.reference == nil {
		return -1, fmt.Errorf("reference tokens: %w", errStoreNotConfigured)
	}
	if clientId != "" {
		err := s.reference.RemoveReferenceTokens(ctx, subjectId, clientId)
		return 0, storeerr.Wrap("reference tokens", err)
	}
	n, err := s.reference.RemoveReferenceTokensBySubject(ctx, subjectId)
	return n, storeerr.Wrap("reference tokens", err)
}

func (s *PersistedGrantService) removePersistedGrants(ctx context.Context, subjectId, clientId string) error {
	if s.persisted == nil {
		return fmt.Errorf("persisted grants: %w", errStoreNotConfigured)
	}
	err := s.persisted.RemoveAll(ctx, &storage.PersistedGrantFilter{SubjectId: subjectId, ClientId: clientId})
	return storeerr.Wrap("persisted grants", err)
}
