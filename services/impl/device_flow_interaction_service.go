// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// DeviceFlowInteractionService is the default services.DeviceFlowInteractionService.
// It reads and replaces device authorizations through the device flow code
// service, writing each decision under the record's version guard; it never
// consults or writes stored consent. With server-side sessions enabled, an
// approval records the device client in the approving session so that
// end-session and back-channel logout reach it.
type DeviceFlowInteractionService struct {
	codes   services.DeviceFlowCodeService
	clients storage.ClientStore
	// sessions is the server-side session store, or nil when server-side
	// sessions are not enabled.
	sessions sessionpkg.Store
	clock    services.SystemClock
	logger   *slog.Logger
}

var _ services.DeviceFlowInteractionService = (*DeviceFlowInteractionService)(nil)

func NewDeviceFlowInteractionService(
	codes services.DeviceFlowCodeService,
	clients storage.ClientStore,
	sessions sessionpkg.Store,
	clock services.SystemClock,
	logger *slog.Logger,
) *DeviceFlowInteractionService {
	return &DeviceFlowInteractionService{
		codes:    codes,
		clients:  clients,
		sessions: sessions,
		clock:    clock,
		logger:   logger,
	}
}

func (s *DeviceFlowInteractionService) GetAuthorizationContext(ctx context.Context, userCode string) (*services.DeviceFlowAuthorizationContext, error) {
	record, client, err := s.pending(ctx, userCode)
	if err != nil {
		return nil, err
	}
	return &services.DeviceFlowAuthorizationContext{
		ClientId:        record.ClientId,
		ClientName:      client.ClientName,
		RequestedScopes: slices.Clone(record.RequestedScopes),
		IsOpenIdRequest: record.IsOpenId,
		Expiration:      expirationOf(record),
	}, nil
}

func (s *DeviceFlowInteractionService) Approve(ctx context.Context, userCode string, subject *claims.ClaimsPrincipal, sessionId string, scopes []string) error {
	record, _, err := s.pending(ctx, userCode)
	if err != nil {
		return err
	}

	approved := utils.Distinct(scopes)
	if subjectIdOf(subject) == "" || len(approved) == 0 {
		return services.ErrDeviceFlowInvalidApproval
	}
	for _, scope := range approved {
		if !slices.Contains(record.RequestedScopes, scope) {
			return services.ErrDeviceFlowInvalidApproval
		}
	}
	if record.IsOpenId && !slices.Contains(approved, wicket.StandardScopesOpenId) {
		return services.ErrDeviceFlowInvalidApproval
	}

	// The client is recorded in the session before the device code is
	// written, so a device code carries a session id only after its client
	// was added to that session's client list. A session that ends or
	// expires between the read and the add leaves the add a no-op while the
	// session id is still written: the same window as on the authorize
	// endpoint path, accepted. An approval that then loses the
	// version-guarded write to a concurrent decision has still recorded the
	// client in the session: the session's client list carries one client
	// too many, which only widens the logout notification, accepted rather
	// than reordering the steps.
	recordedSessionId, err := s.recordSessionClient(ctx, sessionId, subjectIdOf(subject), record.ClientId)
	if err != nil {
		return fmt.Errorf("approve device authorization: %w", err)
	}

	// The requested scopes are narrowed to the approved ones as well: a
	// refresh token issued for this device code is bound to them, so a
	// refresh cannot widen the grant back to the original request.
	updated := *record
	updated.IsAuthorized = true
	updated.AuthorizedScopes = slices.Clone(approved)
	updated.RequestedScopes = slices.Clone(approved)
	updated.Subject = subject
	updated.SessionId = recordedSessionId

	if err := s.codes.UpdateByUserCode(ctx, userCode, &updated, record.Version); err != nil {
		if errors.Is(err, storage.ErrVersionConflict) {
			// A concurrent decision was written after this one read the
			// record as pending: the user code is already handled.
			return services.ErrDeviceFlowUserCodeAlreadyHandled
		}
		return storeerr.Wrap("approve device authorization", err)
	}
	s.debug("device authorization approved", slog.String("clientId", record.ClientId))
	return nil
}

func (s *DeviceFlowInteractionService) Deny(ctx context.Context, userCode string) error {
	record, _, err := s.pending(ctx, userCode)
	if err != nil {
		return err
	}

	// An authorized record without authorized scopes is what the device
	// code validator answers with access_denied.
	updated := *record
	updated.IsAuthorized = true
	updated.AuthorizedScopes = []string{}
	updated.RequestedScopes = slices.Clone(record.RequestedScopes)

	if err := s.codes.UpdateByUserCode(ctx, userCode, &updated, record.Version); err != nil {
		if errors.Is(err, storage.ErrVersionConflict) {
			// A concurrent decision was written after this one read the
			// record as pending: the user code is already handled.
			return services.ErrDeviceFlowUserCodeAlreadyHandled
		}
		return storeerr.Wrap("deny device authorization", err)
	}
	s.debug("device authorization denied", slog.String("clientId", record.ClientId))
	return nil
}

// recordSessionClient adds clientId to the server-side session sessionId
// belongs to and returns the session id to write into the device code. Without
// server-side sessions, or for an empty session id, sessionId is returned as
// is and the session store is not consulted. A session that is missing,
// expired or held by another subject yields "": the approval proceeds without
// a session id rather than carrying one its client is not recorded in. The
// read and the add are not atomic: a session that ends in between turns the
// add into a no-op and sessionId is still returned, a window accepted as on
// the authorize endpoint path.
func (s *DeviceFlowInteractionService) recordSessionClient(ctx context.Context, sessionId, subjectId, clientId string) (string, error) {
	if s.sessions == nil || sessionId == "" {
		return sessionId, nil
	}

	// AddClientID is a silent no-op for a missing session and does not judge
	// expiry, so the session is read first and its expiry judged here to
	// decide whether the session id can be kept and the client recorded.
	session, err := s.sessions.GetSession(ctx, sessionId)
	if err != nil {
		if errors.Is(err, sessionpkg.ErrSessionNotFound) {
			s.warn("device authorization approved without a session id: session not found", slog.String("clientId", clientId), slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)))
			return "", nil
		}
		return "", storeerr.Wrap("get session", err)
	}
	if session == nil {
		s.warn("device authorization approved without a session id: session not found", slog.String("clientId", clientId), slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)))
		return "", nil
	}
	if session.IsExpired(s.clock.Now()) {
		s.warn("device authorization approved without a session id: session expired", slog.String("clientId", clientId), slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)))
		return "", nil
	}
	if session.SubjectID != subjectId {
		s.warn("device authorization approved without a session id: session belongs to another subject", slog.String("clientId", clientId), slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)))
		return "", nil
	}

	if err := s.sessions.AddClientID(ctx, sessionId, clientId); err != nil {
		return "", storeerr.Wrap("record client in session", err)
	}
	return sessionId, nil
}

// pending loads the device authorization for userCode and its client,
// reporting an unknown, expired or already handled user code, in that order.
func (s *DeviceFlowInteractionService) pending(ctx context.Context, userCode string) (*storage_models.DeviceCode, *storage_models.Client, error) {
	record, err := s.codes.FindByUserCode(ctx, userCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil, services.ErrDeviceFlowUserCodeNotFound
		}
		return nil, nil, storeerr.Wrap("find device authorization", err)
	}
	if record == nil {
		return nil, nil, services.ErrDeviceFlowUserCodeNotFound
	}

	client, err := extensions.FindEnabledClientById(ctx, s.clients, record.ClientId)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil, services.ErrDeviceFlowUserCodeNotFound
		}
		return nil, nil, fmt.Errorf("find device authorization client: %w", err)
	}

	if expirationOf(record).Before(s.clock.Now()) {
		return nil, nil, services.ErrDeviceFlowUserCodeExpired
	}
	if record.IsAuthorized {
		return nil, nil, services.ErrDeviceFlowUserCodeAlreadyHandled
	}
	return record, client, nil
}

func (s *DeviceFlowInteractionService) debug(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Debug(msg, args...)
	}
}

func (s *DeviceFlowInteractionService) warn(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

func expirationOf(record *storage_models.DeviceCode) time.Time {
	return record.CreationTime.Add(time.Duration(record.Lifetime) * time.Second)
}

// subjectIdOf returns the sub claim of the principal's primary identity, the
// identity token issuance reads the subject from, or "" when there is none.
func subjectIdOf(subject *claims.ClaimsPrincipal) string {
	if subject == nil {
		return ""
	}
	identity, ok := subject.Identity().(*claims.ClaimsIdentity)
	if !ok || identity == nil {
		return ""
	}
	claim := identity.FindFirst(wicket.JwtClaimTypesSubject)
	if claim == nil {
		return ""
	}
	value, _ := claim.Value.(string)
	return value
}
