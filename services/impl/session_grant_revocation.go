// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gonewx/wicket/internal/sessionstate"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
)

// SessionGrantRevoker removes what a browser session left behind once another
// user signs in on it: the authorization codes, the device codes approved
// within the session and not yet redeemed, the refresh tokens and reference
// tokens issued within the session, and the persisted grants recorded for
// it. Grants of other sessions are not touched. Unredeemed credentials go
// first (authorization codes, then device codes), before the refresh and
// reference tokens they may yield on redemption.
type SessionGrantRevoker struct {
	codes     storage.AuthorizationCodeStore
	devices   storage.DeviceFlowStore
	refresh   storage.RefreshTokenStore
	reference storage.ReferenceTokenStore
	persisted storage.PersistedGrantStore
	logger    *slog.Logger
}

// NewSessionGrantRevoker returns a revoker over the given stores. A nil store
// is skipped.
func NewSessionGrantRevoker(
	codes storage.AuthorizationCodeStore,
	devices storage.DeviceFlowStore,
	refresh storage.RefreshTokenStore,
	reference storage.ReferenceTokenStore,
	persisted storage.PersistedGrantStore,
	logger *slog.Logger,
) *SessionGrantRevoker {
	return &SessionGrantRevoker{codes: codes, devices: devices, refresh: refresh, reference: reference, persisted: persisted, logger: logger}
}

// Revoke removes the grants bound to sessionId from every store. Each store
// is asked once whatever the others report; the failures are joined, logged
// as one warning and returned. The returned error carries one line per
// failing store naming the store and only the type of its error, whose text
// may repeat the session id; it unwraps to each store's error for errors.Is
// and errors.As. The removals are not cancelled with ctx.
// formerSubject is the subject the session
// belonged to and only appears in the log. An empty sessionId removes
// nothing: it would match every grant issued outside a session.
func (r *SessionGrantRevoker) Revoke(ctx context.Context, sessionId, formerSubject string) error {
	if r == nil || sessionId == "" {
		return nil
	}

	// A sign-in whose client goes away must not leave the revocation half
	// done: the removals keep the request's values but not its cancellation.
	ctx = context.WithoutCancel(ctx)

	// A count of -1 marks a store the revoker was not given.
	codes, devices, refresh, reference := -1, -1, -1, -1
	var errs []error
	var failures []string
	// fail records the failure of store, whose error the caller already
	// redacted as storeerr.Wrap(store, err): it reads "<store>: <type of the
	// store's error>" and unwraps to the store's error.
	fail := func(store string, redacted error) {
		errs = append(errs, redacted)
		failures = append(failures, fmt.Sprintf("%s (%s)", store, storeerr.Type(redacted)))
	}
	if r.codes != nil {
		n, err := r.codes.RemoveAuthorizationCodesBySession(ctx, sessionId)
		codes = n
		if err != nil {
			fail("authorization codes", storeerr.Wrap("authorization codes", err))
		}
	}
	if r.devices != nil {
		n, err := r.devices.RemoveDeviceCodesBySession(ctx, sessionId)
		devices = n
		if err != nil {
			fail("device codes", storeerr.Wrap("device codes", err))
		}
	}
	if r.refresh != nil {
		n, err := r.refresh.RemoveRefreshTokensBySession(ctx, sessionId)
		refresh = n
		if err != nil {
			fail("refresh tokens", storeerr.Wrap("refresh tokens", err))
		}
	}
	if r.reference != nil {
		n, err := r.reference.RemoveReferenceTokensBySession(ctx, sessionId)
		reference = n
		if err != nil {
			fail("reference tokens", storeerr.Wrap("reference tokens", err))
		}
	}
	if r.persisted != nil {
		if err := r.persisted.RemoveAll(ctx, &storage.PersistedGrantFilter{SessionId: sessionId}); err != nil {
			fail("persisted grants", storeerr.Wrap("persisted grants", err))
		}
	}

	err := errors.Join(errs...)
	if r.logger == nil {
		return err
	}
	attrs := []any{
		slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)),
		slog.String("formerSubject", formerSubject),
		slog.Int("authorizationCodes", codes),
		slog.Int("deviceCodes", devices),
		slog.Int("refreshTokens", refresh),
		slog.Int("referenceTokens", reference),
	}
	if err != nil {
		// Only the failing stores and their error types are logged: a store's
		// error text may repeat the session id it was given.
		r.logger.WarnContext(ctx, "Revoking the grants of a browser session failed",
			append(attrs, slog.String("failures", strings.Join(failures, ", ")))...)
		return err
	}
	r.logger.InfoContext(ctx, "Revoked the grants of a browser session after its subject changed", attrs...)
	return nil
}

// RevokeOnlineRefreshTokens removes the online refresh tokens bound to
// sessionId: those whose scopes do not hold offline_access. Offline refresh
// tokens and the other grants of the session are kept. A failure is logged as
// one warning naming the session id prefix and the type of the store's error
// (errorType), and returned as "remove online refresh tokens: <type of the
// store's error>", which unwraps to the store's error. The removal is not cancelled with ctx. A revoker
// without a refresh token store and an empty sessionId remove nothing.
func (r *SessionGrantRevoker) RevokeOnlineRefreshTokens(ctx context.Context, sessionId string) error {
	if r == nil || r.refresh == nil || sessionId == "" {
		return nil
	}

	// A logout whose browser goes away must not leave the removal half done:
	// it keeps the request's values but not its cancellation.
	ctx = context.WithoutCancel(ctx)

	removed, err := r.refresh.RemoveOnlineRefreshTokensBySession(ctx, sessionId)
	if err != nil {
		// Only the error type is logged and returned: a store's error text
		// may repeat the session id it was given (DW-611).
		if r.logger != nil {
			r.logger.WarnContext(ctx, "Revoking the online refresh tokens of a browser session failed",
				slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)),
				storeerr.Attr(err),
			)
		}
		return storeerr.Wrap("remove online refresh tokens", err)
	}
	if r.logger == nil {
		return nil
	}
	r.logger.InfoContext(ctx, "Revoked the online refresh tokens of a browser session",
		slog.String("sessionIdPrefix", sessionIdPrefix(sessionId)),
		slog.Int("refreshTokens", removed),
	)
	return nil
}

// LogoutRefreshTokenRevoker removes, at logout, the online refresh tokens of
// the browser session a logout context names. The context is checked against
// the session store first, with the rules back-channel logout applies (see
// verifyLogoutContext): a context that names an unknown or expired session, or
// a subject other than the session's, revokes nothing.
type LogoutRefreshTokenRevoker struct {
	revoker  *SessionGrantRevoker
	sessions sessionpkg.Store
	clock    services.SystemClock
	logger   *slog.Logger
}

// NewLogoutRefreshTokenRevoker returns a revoker over the given refresh token
// and session stores.
func NewLogoutRefreshTokenRevoker(
	refresh storage.RefreshTokenStore,
	sessions sessionpkg.Store,
	clock services.SystemClock,
	logger *slog.Logger,
) *LogoutRefreshTokenRevoker {
	return &LogoutRefreshTokenRevoker{
		revoker:  NewSessionGrantRevoker(nil, nil, refresh, nil, nil, logger),
		sessions: sessions,
		clock:    clock,
		logger:   logger,
	}
}

// RevokeOnlineRefreshTokens checks the logout context against its session
// and removes the session's online refresh tokens. A context that fails the
// check revokes nothing and returns nil; the check logs why. A failed removal
// is logged once by the revoker and returned.
func (r *LogoutRefreshTokenRevoker) RevokeOnlineRefreshTokens(ctx context.Context, logout *contexts.LogoutNotificationContext) error {
	if r == nil || logout == nil {
		return nil
	}
	verified, ok := verifyLogoutContext(ctx, r.sessions, r.clock, r.logger, "end-session refresh token revocation", logout)
	if !ok {
		return nil
	}
	return r.revoker.RevokeOnlineRefreshTokens(ctx, verified.SessionId)
}

// sessionIdPrefix is the part of a session id that may be logged.
func sessionIdPrefix(sessionId string) string { return sessionstate.LoggableID(sessionId) }

// sessionSubjectChanged reports whether signing in newSubject on the session
// record changes the session's subject: the record names a subject and the
// new one is another, non-empty subject.
func sessionSubjectChanged(record *sessionpkg.Record, newSubject string) bool {
	return record != nil && record.SubjectID != "" && newSubject != "" && record.SubjectID != newSubject
}

// sessionContinues reports whether signing in newSubject continues the session
// of record instead of starting a new one, as far as the subject goes: the
// record names a subject and it is newSubject. The caller judges the expiry
// of the record: while the revocation is on an expired session is continued
// too, so that the grants bound to it stay with it and are still revoked when
// another subject later signs in on it; while it is off an expired session is
// not continued, see CreateSessionId.
func sessionContinues(record *sessionpkg.Record, newSubject string) bool {
	return record != nil && record.SubjectID != "" && record.SubjectID == newSubject
}
