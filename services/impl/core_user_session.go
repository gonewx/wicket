// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/utils"
)

type UserSession struct {
	accessor        accessor.HttpContextAccessor
	handlerProvider auth.HandlerProvider
	schemes         auth.SchemeProvider
	items           map[string]any
	user            *claims.ClaimsPrincipal
	session         string
	clients         []string
	store           sessionpkg.Store
	clock           services.SystemClock
	logger          *slog.Logger
	enabled         bool
	lifetime        time.Duration
	cookieName      string
	cookieSecure    bool
	cookieSameSite  http.SameSite
	// retention is how long the session cookie outlives the record it
	// names while the revocation is on, see writeSessionCookie; <= 0 means
	// lifetime.
	retention time.Duration
	// restoreDone records that this request-scoped instance already tried to
	// restore its session from the session cookie, or no longer may (after a
	// session was created or removed in this request).
	restoreDone bool
	// signedInSubject is the subject whose session CreateSessionId created
	// or continued in this request; a later sign-in of the same subject in
	// the same request reuses that session, see CreateSessionId.
	// RemoveSessionIdCookie clears it.
	signedInSubject string

	// revoker, when set, removes the grants of the session named by the
	// session cookie once another subject signs in on it, see
	// SetSessionGrantRevoker. revokedSession is the session this instance
	// already revoked, so one request revokes it at most once.
	revoker        *SessionGrantRevoker
	revokedSession string
	// cookieProtector, set together with revoker, protects the session id
	// the session cookie carries, see SetSessionGrantRevoker.
	cookieProtector dp.DataProtector
}

func NewUserSession(
	accessor accessor.HttpContextAccessor,
	handlerProvider auth.HandlerProvider,
	options *config_options.WicketOptions,
	clock services.SystemClock,
	urls services.ServerUrls,
	logger *slog.Logger,
	schemes auth.SchemeProvider,
	store sessionpkg.Store,
) *UserSession {
	enabled := false
	lifetime := 14 * 24 * time.Hour
	var retention time.Duration
	cookieName := "wicket.session"
	cookieSecure := true
	cookieSameSite := http.SameSiteNoneMode
	if options != nil && options.ServerSideSessions != nil {
		enabled = options.ServerSideSessions.Enabled
		if options.ServerSideSessions.SessionLifetime > 0 {
			lifetime = options.ServerSideSessions.SessionLifetime
		}
		retention = options.ServerSideSessions.ExpiredSessionRetention
		if options.ServerSideSessions.CookieName != "" {
			cookieName = options.ServerSideSessions.CookieName
		}
		cookieSecure = options.ServerSideSessions.CookieSecure
		if options.ServerSideSessions.CookieSameSite != 0 {
			cookieSameSite = options.ServerSideSessions.CookieSameSite
		}
	}
	return &UserSession{
		accessor:        accessor,
		handlerProvider: handlerProvider,
		schemes:         schemes,
		items:           map[string]any{},
		store:           store,
		clock:           clock,
		logger:          logger,
		enabled:         enabled,
		lifetime:        lifetime,
		retention:       retention,
		cookieName:      cookieName,
		cookieSecure:    cookieSecure,
		cookieSameSite:  cookieSameSite,
	}
}

// responseWriter returns the current response writer when the accessor also
// exposes one; nil otherwise (e.g. outside a request scope).
func (s *UserSession) responseWriter() http.ResponseWriter {
	if s.accessor == nil {
		return nil
	}
	if rw, ok := s.accessor.(accessor.HttpResponseWriterAccessor); ok {
		return rw.ResponseWriter()
	}
	return nil
}

// writeSessionCookie writes the session cookie of sessionID: the session id
// itself, or its protected form while the revocation is on. The cookie lives
// for one session lifetime; while the revocation is on it lives for the
// retention longer (ExpiredSessionRetention, one session lifetime when not
// set), so that the browser still names its session after the record
// expired: the same subject signing in again continues it, and another
// subject signing in revokes its grants.
func (s *UserSession) writeSessionCookie(sessionID string) {
	w := s.responseWriter()
	if w == nil {
		return
	}
	value := sessionID
	if s.cookieProtector != nil {
		value = base64.RawURLEncoding.EncodeToString(s.cookieProtector.Protect([]byte(sessionID)))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName,
		Value:    value,
		MaxAge:   s.sessionCookieMaxAge(),
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: s.cookieSameSite,
		Path:     "/",
	})
}

// sessionCookieMaxAge is the Max-Age of the session cookie in seconds, see
// writeSessionCookie.
func (s *UserSession) sessionCookieMaxAge() int {
	if s.revoker == nil {
		return int(s.lifetime.Seconds())
	}
	return int((s.lifetime + s.expiredSessionRetention()).Seconds())
}

// expiredSessionRetention is how long, while the revocation is on, the
// session cookie outlives the record it names: the configured retention, or
// one session lifetime when it is not set.
func (s *UserSession) expiredSessionRetention() time.Duration {
	if s.retention <= 0 {
		return s.lifetime
	}
	return s.retention
}

// withinRetention reports whether the expired record rec is still within the
// expired session retention at now: the session cookie written when it was
// last renewed still lives.
func (s *UserSession) withinRetention(rec *sessionpkg.Record, now time.Time) bool {
	return now.Before(rec.Expires.Add(s.expiredSessionRetention()))
}

func (s *UserSession) clearSessionCookie() {
	w := s.responseWriter()
	if w == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName,
		Value:    "",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: s.cookieSameSite,
		Path:     "/",
	})
}

func (s *UserSession) readSessionCookie() string {
	if s.accessor == nil {
		return ""
	}
	req := s.accessor.Request()
	if req == nil {
		return ""
	}
	cookie, err := req.Cookie(s.cookieName)
	if err != nil {
		return ""
	}
	if s.cookieProtector == nil {
		return cookie.Value
	}
	sessionID := s.unprotectSessionCookie(cookie.Value)
	if sessionID == "" {
		// A value that is not a protected session id, such as a plain
		// session id, counts as no session cookie.
		s.clearSessionCookie()
	}
	return sessionID
}

// unprotectSessionCookie returns the session id protected in value, or ""
// when value does not hold one.
func (s *UserSession) unprotectSessionCookie(value string) string {
	if value == "" {
		return ""
	}
	protected, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return ""
	}
	sessionID, err := s.cookieProtector.Unprotect(protected)
	if err != nil {
		return ""
	}
	return string(sessionID)
}

// EnsureSessionIdCookie loads the session from the request cookie into internal
// state when server-side sessions are enabled. If the cookie references a
// session that is missing, or, while the revocation is off, expired, the
// cookie is cleared and internal state stays empty (graceful degradation, not
// an error). Any other failure to read the session store is returned; its
// text names only the type of the store's error (see sessionStoreError).
// While the revocation is off, the session is adopted only when the record
// has not expired and the request's authenticated subject is the record's
// subject; otherwise the cookie is cleared too, also for a request without an
// authenticated user.
//
// While the revocation is on (SetSessionGrantRevoker), a request without an
// authenticated user is handled as restore handles it: the store is not read,
// the cookie is kept and nil is returned (a cookie that cannot be unprotected
// is still cleared). An expired record of an authenticated request is handled
// as restore handles it too, see retainExpiredSession: for the record's own
// subject within the expired session retention the record is renewed, the
// cookie is written again and the session is adopted with its recorded
// clients; a failure to renew it adopts nothing, keeps the cookie, is logged
// and returned as an error whose text names only the type of the store's
// error. For the own subject past the retention the session is not adopted,
// the cookie is kept and a warning is logged; for another subject the
// session's grants are revoked before the cookie is cleared and a warning is
// logged. No log names the session id.
func (s *UserSession) EnsureSessionIdCookie(ctx context.Context) error {
	if !s.enabled || s.store == nil {
		return nil
	}
	if s.session != "" {
		return nil
	}

	sessionID := s.readSessionCookie()
	if sessionID == "" {
		return nil
	}
	if s.revoker != nil && extensions.GetSubjectIdFromPrincipal(s.GetUser()) == "" {
		return nil
	}

	rec, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, sessionpkg.ErrSessionNotFound) {
			s.clearSessionCookie()
			return nil
		}
		return &sessionStoreError{op: "load session", err: err}
	}
	if rec == nil {
		s.clearSessionCookie()
		return nil
	}
	if s.revoker != nil && s.clock != nil && rec.IsExpired(s.clock.Now()) {
		if subjectId := extensions.GetSubjectIdFromPrincipal(s.GetUser()); subjectId != "" {
			s.restoreDone = true
			return s.retainExpiredSession(ctx, sessionID, rec, subjectId)
		}
	}
	if !s.restoredSessionAdoptable(rec) {
		s.clearSessionCookie()
		return nil
	}

	s.session = rec.SessionID
	s.clients = append([]string(nil), rec.ClientIDs...)
	return nil
}

// restoredSessionAdoptable reports whether the session of rec, named by the
// session cookie, may become this request's session: the record has not
// expired and the request's authenticated subject is its subject. An expired
// record is never adoptable; while the revocation is on, the callers first
// hand it to retainExpiredSession.
func (s *UserSession) restoredSessionAdoptable(rec *sessionpkg.Record) bool {
	if s.clock != nil && rec.IsExpired(s.clock.Now()) {
		return false
	}
	subjectId := extensions.GetSubjectIdFromPrincipal(s.GetUser())
	return subjectId != "" && subjectId == rec.SubjectID
}

func (s *UserSession) RemoveSessionIdCookie() error {
	if s.enabled {
		s.clearSessionCookie()
	}
	s.session = ""
	s.clients = nil
	s.signedInSubject = ""
	s.restoreDone = true
	return nil
}

// restore lazily recovers the session referenced by the session cookie of the
// current request, at most once per instance. The recovered session is adopted
// only when the request carries an authenticated user whose subject is the
// session's subject.
//
// A request without an authenticated user is treated as having no session
// without reading the store, and a cookie that names a session is kept (a
// cookie that cannot be unprotected is still cleared by readSessionCookie, as
// before): a cross-site request, which does not carry the host's
// authentication cookie, must not be able to clear the session cookie of the
// browser. An authenticated request is treated as having no session, and the
// cookie is cleared, when its subject is not the session's subject or the
// session record is missing or expired; a missing or expired record is logged
// as a warning, without the session id, since signing out will not notify any
// relying party. A store failure is logged and the request is treated as
// having no session too, but the cookie is kept for a later request; the
// request does not fail.
//
// While the revocation is on (SetSessionGrantRevoker), an expired record is
// compared with the request's subject before the cookie is touched, see
// retainExpiredSession: for the record's own subject within the expired
// session retention the record is renewed, the cookie is written again and
// the session is adopted with its recorded clients, so that authorization
// binds new grants to it and signing out notifies its relying parties; a
// failure to renew it adopts nothing, keeps the cookie and is logged, and the
// request does not fail. For the own subject past the retention the session
// is not adopted, the warning is logged and the cookie is kept; for another
// subject the session's grants are revoked, the warning is logged and the
// cookie is cleared.
func (s *UserSession) restore() {
	if s.session != "" || s.restoreDone {
		return
	}
	s.restoreDone = true
	if !s.enabled || s.store == nil || s.accessor == nil {
		return
	}
	request := s.accessor.Request()
	if request == nil {
		return
	}
	sessionID := s.readSessionCookie()
	if sessionID == "" {
		return
	}

	subjectId := extensions.GetSubjectIdFromPrincipal(s.GetUser())
	if subjectId == "" {
		return
	}

	rec, err := s.store.GetSession(request.Context(), sessionID)
	if err != nil {
		if errors.Is(err, sessionpkg.ErrSessionNotFound) {
			s.dropLostSession("not_found")
			return
		}
		if s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("restore session: cannot load session", slog.String("errorType", fmt.Sprintf("%T", err)))
		}
		return
	}
	if rec == nil {
		s.dropLostSession("not_found")
		return
	}
	if s.clock != nil && rec.IsExpired(s.clock.Now()) {
		if s.revoker != nil {
			// A renewal failure is logged by retainExpiredSession; the
			// request goes on without a session.
			_ = s.retainExpiredSession(request.Context(), sessionID, rec, subjectId)
			return
		}
		s.dropLostSession("expired")
		return
	}

	if subjectId != rec.SubjectID {
		s.revokeOnSubjectChange(request.Context(), sessionID, rec, subjectId)
		s.clearSessionCookie()
		return
	}

	s.session = rec.SessionID
	s.clients = append([]string(nil), rec.ClientIDs...)
}

// dropLostSession clears the session cookie of an authenticated request whose
// cookie names a session record that is gone for reason ("not_found" or
// "expired"), and warns that signing out will not notify any relying party.
// The session id is left out of the log.
func (s *UserSession) dropLostSession(reason string) {
	s.warnLostSession(reason)
	s.clearSessionCookie()
}

// warnLostSession warns that the session named by the session cookie is gone
// for reason, see dropLostSession, without touching the cookie.
func (s *UserSession) warnLostSession(reason string) {
	if s.logger != nil {
		s.logger.Warn("restore session: the session named by the session cookie is missing or expired; signing out will not notify relying parties",
			slog.String("reason", reason))
	}
}

// retainExpiredSession handles, while the revocation is on, the expired
// record rec of the session sessionID that the session cookie of a request
// authenticated as subjectId names. The record is left in the store.
//
// For the record's own subject within the expired session retention (the
// cookie written at its last renewal still lives), the session is continued
// as a sign-in continues it (see CreateSessionId): the record is renewed, the
// cookie is written again and the session is adopted with its recorded
// clients, so the session slides with authenticated use. When the renewal
// fails nothing is adopted, the cookie is kept, a warning naming only the
// error type is logged and the wrapped error is returned. For the own subject
// past the retention, which only a replayed cookie reaches, the session is
// not adopted and the cookie is kept. For another subject the session's
// grants are revoked first and the cookie is cleared after.
func (s *UserSession) retainExpiredSession(ctx context.Context, sessionID string, rec *sessionpkg.Record, subjectId string) error {
	if !sessionContinues(rec, subjectId) {
		s.revokeOnSubjectChange(ctx, sessionID, rec, subjectId)
		s.dropLostSession("expired")
		return nil
	}
	now := s.clock.Now()
	if !s.withinRetention(rec, now) {
		s.warnLostSession("expired")
		return nil
	}
	if err := s.continueSession(ctx, sessionID, rec, now); err != nil {
		if s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("restore session: cannot renew the expired session",
				slog.String("errorType", fmt.Sprintf("%T", err)))
		}
		return &expiredSessionRenewalError{err: err}
	}
	return nil
}

// expiredSessionRenewalError is the failure to renew an expired session in
// retainExpiredSession. Its text names only the type of the store's error,
// which may repeat the session id; it unwraps to that error.
type expiredSessionRenewalError struct{ err error }

func (e *expiredSessionRenewalError) Error() string {
	return fmt.Sprintf("restore session: renew expired session: %T", e.err)
}

func (e *expiredSessionRenewalError) Unwrap() error { return e.err }

// sessionStoreError is a failure of a store consulted about a session: the
// session store failures returned by EnsureSessionIdCookie, CreateSessionId
// and DeviceFlowInteractionService.Approve, and, in SessionGrantRevoker.Revoke,
// the failures of the grant stores (authorization codes, device codes, refresh
// and reference tokens, persisted grants) asked to remove a session's grants,
// with op naming the store. Its text names the operation and only the type of
// the store's error, which may repeat the session id, so that a host logging
// the error does not log the session id; it unwraps to that error for
// errors.Is and errors.As.
type sessionStoreError struct {
	op  string
	err error
}

func (e *sessionStoreError) Error() string {
	return e.op + ": " + fmt.Sprintf("%T", e.err)
}

func (e *sessionStoreError) Unwrap() error { return e.err }

// SetSessionGrantRevoker makes the user session revoke the grants of the
// browser session it finds in the session cookie when a different subject
// signs in on that session: when a session is created, and when a request's
// authenticated subject does not match the session it carries. It takes
// effect only while server-side sessions are enabled; a nil revoker turns it
// off, and the protector is then ignored.
//
// With a revoker set, the same subject signing in again continues the
// session instead of starting a new one (see CreateSessionId), the session
// cookie outlives the session record by ExpiredSessionRetention (see
// writeSessionCookie), a restored session whose record expired keeps the
// cookie for its own subject and is revoked for another one (see restore and
// EnsureSessionIdCookie), an authenticated request of the session's own
// subject whose record expired within that retention renews and adopts the
// session (see retainExpiredSession), and the
// session cookie no longer carries the session id, which relying parties
// learn as sid, but its protected form: protector protects it on every
// write and unprotects it on every read, and a cookie it cannot unprotect,
// a plain session id among them, counts as no session cookie and is
// cleared. A revoker without a protector panics: without one, anybody
// knowing a sid could make the session cookie name that session.
func (s *UserSession) SetSessionGrantRevoker(revoker *SessionGrantRevoker, protector dp.DataProtector) {
	if revoker == nil {
		s.revoker = nil
		s.cookieProtector = nil
		return
	}
	if protector == nil {
		panic("SetSessionGrantRevoker requires a session cookie protector together with the revoker")
	}
	s.revoker = revoker
	s.cookieProtector = protector
}

// revokeOnSubjectChange revokes the grants of the session sessionID, whose
// record is rec, when signing in newSubject changes its subject. A failure
// is logged by the revoker and does not reach the caller.
func (s *UserSession) revokeOnSubjectChange(ctx context.Context, sessionID string, rec *sessionpkg.Record, newSubject string) {
	if s.revoker == nil || sessionID == "" || sessionID == s.revokedSession {
		return
	}
	if !sessionSubjectChanged(rec, newSubject) {
		return
	}
	s.revokedSession = sessionID
	_ = s.revoker.Revoke(ctx, sessionID, rec.SubjectID)
}

// revokeBeforeSignIn applies revokeOnSubjectChange to the session the
// request's session cookie names, before principal signs in. An expired
// record still counts: its grants may outlive it, and the session store
// returns expired records as stored. A missing record or a store failure
// revokes nothing; the failure is logged.
//
// It returns the session id the cookie names and the record read for it, so
// that the caller can decide on the same read whether the sign-in continues
// that session, which it does for the same subject whether or not the record
// has expired. The record is nil when nothing was read: the revocation is
// off, server-side sessions are off, the request carries no session cookie,
// the record is missing or the read failed.
func (s *UserSession) revokeBeforeSignIn(ctx context.Context, principal *claims.ClaimsPrincipal) (string, *sessionpkg.Record) {
	if s.revoker == nil || !s.enabled || s.store == nil {
		return "", nil
	}
	sessionID := s.readSessionCookie()
	if sessionID == "" {
		return "", nil
	}
	rec, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		if !errors.Is(err, sessionpkg.ErrSessionNotFound) && s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("create session: cannot load the former session", slog.String("errorType", fmt.Sprintf("%T", err)))
		}
		return "", nil
	}
	s.revokeOnSubjectChange(ctx, sessionID, rec, extensions.GetSubjectIdFromPrincipal(principal))
	return sessionID, rec
}

// CreateSessionId establishes the session of principal signing in.
//
// While the grants of a browser session are revoked when another subject
// signs in on it (SetSessionGrantRevoker) and server-side sessions are
// enabled, a sign-in continues the session the session cookie names when its
// record exists and belongs to the subject signing in, expired or not: the
// session id is kept, the record is renewed (Renewed and Expires move forward
// by one session lifetime, nothing else changes), the cookie is written again
// for the same session id and the clients recorded for the session become this
// instance's clients, so that a later logout notifies them too. A failure to
// renew the record fails the sign-in. A session store failure is returned
// with a text naming only the type of the store's error (see
// sessionStoreError). In every other case, and whenever the
// revocation or server-side sessions are off, a new session id is created.
// The record expires one session lifetime after the sign-in, while the cookie
// written for it lives for one session lifetime, or, while the revocation is
// on, for the retention longer (see writeSessionCookie): the browser keeps
// naming the session after its record expired, so that a later sign-in still
// finds it.
// While the revocation is on, the session cookie the request carries names a
// session only when it holds that session's protected id.
//
// CreateSessionId is idempotent within a request: once this request-scoped
// instance created or continued a session, a later call for a principal with
// the same subject returns that session id without reading or writing the
// session store and without writing the cookie again. This keeps a single
// session when both the host's sign-in handler and the authentication service
// establish it. A principal with another subject gets a new session as above;
// RemoveSessionIdCookie ends the reuse.
func (s *UserSession) CreateSessionId(ctx context.Context, principal *claims.ClaimsPrincipal, properties *auth.Properties) (string, error) {
	subjectID := extensions.GetSubjectIdFromPrincipal(principal)
	if s.signedInSubject != "" && s.session != "" && subjectID == s.signedInSubject {
		s.user = principal
		return s.session, nil
	}
	s.signedInSubject = ""

	s.restoreDone = true
	formerID, former := s.revokeBeforeSignIn(ctx, principal)
	s.user = principal

	if former != nil && s.clock != nil {
		now := s.clock.Now()
		if sessionContinues(former, subjectID) {
			id, err := s.renewSession(ctx, formerID, former, now)
			if err == nil {
				s.signedInSubject = subjectID
			}
			return id, err
		}
	}

	sessionId, err := utils.CreateUniqueId(32, utils.Hex)
	if err != nil {
		s.user = nil
		return "", fmt.Errorf("create session: generate session id: %w", err)
	}
	s.session = sessionId

	if s.enabled && s.store != nil {
		if s.clock == nil {
			s.session = ""
			s.user = nil
			return "", fmt.Errorf("create session: clock not configured")
		}
		now := s.clock.Now()
		rec := &sessionpkg.Record{
			SessionID: s.session,
			SubjectID: extensions.GetSubjectIdFromPrincipal(principal),
			Created:   now,
			Renewed:   now,
			Expires:   now.Add(s.lifetime),
		}
		if err := s.store.CreateSession(ctx, rec); err != nil {
			s.session = ""
			s.user = nil
			return "", &sessionStoreError{op: "create session", err: err}
		}
		s.writeSessionCookie(s.session)
	}

	s.signedInSubject = subjectID
	return s.session, nil
}

// renewSession continues the session sessionID, whose record rec was read for
// this sign-in, see CreateSessionId. A failure leaves no session and no user.
func (s *UserSession) renewSession(ctx context.Context, sessionID string, rec *sessionpkg.Record, now time.Time) (string, error) {
	if err := s.continueSession(ctx, sessionID, rec, now); err != nil {
		s.session = ""
		s.user = nil
		s.clients = nil
		return "", &sessionStoreError{op: "create session: renew session", err: err}
	}
	return s.session, nil
}

// continueSession renews the record rec of the session sessionID at now
// through session.Store.RenewSession (Renewed and Expires move forward by one
// session lifetime, nothing else changes), then adopts the session with the
// clients of the renewed record and writes the session cookie again. The
// renewal is atomic in the store and returns the record as stored, so a client
// id appended concurrently by AddClientID after rec was read is kept and
// adopted. When the record has disappeared since it was read (the store
// reports ErrSessionNotFound) the session is adopted as before, with the
// clients of rec, and no record is created; the next request restoring the
// session clears the cookie. Any other failure to renew changes nothing and is
// returned as the store reported it.
func (s *UserSession) continueSession(ctx context.Context, sessionID string, rec *sessionpkg.Record, now time.Time) error {
	clients := rec.ClientIDs
	renewed, err := s.store.RenewSession(ctx, sessionID, now, now.Add(s.lifetime))
	switch {
	case err == nil:
		if renewed != nil {
			clients = renewed.ClientIDs
		}
	case errors.Is(err, sessionpkg.ErrSessionNotFound):
	default:
		return err
	}
	s.session = sessionID
	s.clients = append([]string(nil), clients...)
	s.writeSessionCookie(s.session)
	return nil
}

func (s *UserSession) GetSessionId() string {
	s.restore()
	return s.session
}

func (s *UserSession) GetClientList() ([]string, error) {
	s.restore()
	return append([]string(nil), s.clients...), nil
}

// GetUser returns the user established for the current request. When no session
// was created in this request, it restores the authenticated user from the
// authentication ticket via the default authenticate scheme's handler. It is a
// read-only recovery: no session is written and no cookie is emitted. A nil
// handler provider, absent default scheme, absent request, or empty result
// yields nil.
func (s *UserSession) GetUser() *claims.ClaimsPrincipal {
	if s.user != nil {
		return s.user
	}
	if s.handlerProvider == nil || s.schemes == nil {
		return nil
	}
	scheme := s.schemes.GetDefaultAuthenticateScheme()
	if scheme == nil {
		return nil
	}
	if s.accessor == nil {
		return nil
	}
	request := s.accessor.Request()
	if request == nil {
		return nil
	}
	handler, err := s.handlerProvider.GetHandler(request, s.responseWriter(), scheme.Name)
	if err != nil || handler == nil {
		return nil
	}
	result, err := handler.Authenticate()
	if err != nil || result == nil || result.None {
		return nil
	}
	return result.Principal
}

// AddClientId records clientId for the session of this instance. It writes to
// the session store only for a session this instance judged valid: one
// restore or EnsureSessionIdCookie adopted after checking its expiry, one
// they renewed and adopted because its record expired within the expired
// session retention while the revocation is on (see retainExpiredSession),
// or one CreateSessionId just created or renewed. The store does not judge
// expiry. A renewal (session.Store.RenewSession) changes only the record's
// times, so a client id recorded here concurrently with a renewal of the same
// session is not lost.
func (s *UserSession) AddClientId(ctx context.Context, clientId string) error {
	s.restore()
	if !utils.Contains(s.clients, clientId) {
		s.clients = append(s.clients, clientId)
	}

	if s.enabled && s.store != nil && s.session != "" {
		if err := s.store.AddClientID(ctx, s.session, clientId); err != nil && s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("failed to persist client id to session store",
				slog.String("clientId", clientId),
				slog.String("errorType", fmt.Sprintf("%T", err)),
			)
		}
	}

	return nil
}

func (s *UserSession) Item(key string) (any, bool) {
	v, ok := s.items[key]
	return v, ok
}

func (s *UserSession) SetItem(key string, item any) { s.items[key] = item }
