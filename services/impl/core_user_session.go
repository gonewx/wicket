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
	"github.com/gonewx/wicket/internal/sessionstate"
	"github.com/gonewx/wicket/internal/storeerr"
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
	// recordedClients are the clients the record of the session
	// recordedSession held when this request read or renewed it. Unlike
	// clients, they never include a client the store does not hold.
	recordedSession string
	recordedClients []string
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
	// stateCookie accompanies the session cookie for the check session page.
	// It never identifies a session.
	stateCookie sessionstate.Cookie
	// restoreDone records that this request-scoped instance already judged
	// the session its session cookie names, see restoreFrom, or no longer may
	// (after a session was created or removed in this request).
	restoreDone bool
	// restoreErr is the failure to renew the expired session judged in this
	// request, which EnsureSessionIdCookie returns again on a later call.
	restoreErr error
	// removed records that this instance ended the session of its request:
	// a later sign-in in the request does not continue it.
	removed bool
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
		stateCookie:     sessionstate.NewCookie(options),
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
// subject signing in revokes its grants. The state cookie of the check session
// page follows, for one session lifetime in either case.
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
	s.stateCookie.Write(w, s.accessor.Request(), sessionID, s.lifetime)
}

// syncStateCookie writes the state cookie for the session just restored from
// rec, for the rest of its life, when the request does not carry it.
func (s *UserSession) syncStateCookie(rec *sessionpkg.Record) {
	w := s.responseWriter()
	if w == nil {
		return
	}
	lifetime := s.lifetime
	if s.clock != nil && !rec.Expires.IsZero() {
		lifetime = rec.Expires.Sub(s.clock.Now())
	}
	s.stateCookie.Sync(w, s.accessor.Request(), s.session, lifetime)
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

// clearSessionCookie clears the session cookie and the state cookie with it.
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
	s.stateCookie.Clear(w)
}

func (s *UserSession) readSessionCookie() string {
	sessionID, present := s.sessionCookieId()
	if present && sessionID == "" && s.cookieProtector != nil {
		// A value that is not a protected session id, such as a plain
		// session id, counts as no session cookie.
		s.clearSessionCookie()
	}
	return sessionID
}

// sessionCookieId returns the session id the session cookie of the request
// names, or "" when it names none, and whether the request carries the cookie.
// It leaves the cookie alone.
func (s *UserSession) sessionCookieId() (string, bool) {
	if s.accessor == nil {
		return "", false
	}
	req := s.accessor.Request()
	if req == nil {
		return "", false
	}
	cookie, err := req.Cookie(s.cookieName)
	if err != nil {
		return "", false
	}
	if s.cookieProtector == nil {
		return cookie.Value, true
	}
	return s.unprotectSessionCookie(cookie.Value), true
}

// RequestSessionId returns the session id the session cookie of the request
// names, whether or not that session was or can be restored, or "" without
// one and while server-side sessions are off. It is only good for comparing:
// neither the store nor the user of the request has confirmed it. It reads no
// store and writes no cookie.
func (s *UserSession) RequestSessionId() string {
	if !s.enabled {
		return ""
	}
	sessionID, _ := s.sessionCookieId()
	return sessionID
}

// EndedSession returns the record of the session this instance ended with
// RemoveSessionIdCookie, so that a logout page that signs out first can still
// notify its relying parties. It returns nil when no session was ended or a
// new one was created since, and when the record is missing, expired or not
// one of the request's user. A failure to read the store is logged with the
// error type only and gives nil as well. The session is not restored and no
// cookie is written.
func (s *UserSession) EndedSession(ctx context.Context) *sessionpkg.Record {
	if !s.enabled || !s.removed || s.session != "" || s.store == nil {
		return nil
	}
	sessionID := s.RequestSessionId()
	subjectId := extensions.GetSubjectIdFromPrincipal(s.GetUser())
	if sessionID == "" || subjectId == "" {
		return nil
	}
	rec, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		if !errors.Is(err, sessionpkg.ErrSessionNotFound) && s.logger != nil {
			s.logger.Warn("logout context: cannot load the ended session; its relying parties may not be notified", storeerr.Attr(err))
		}
		return nil
	}
	if rec == nil || rec.SubjectID != subjectId || (s.clock != nil && rec.IsExpired(s.clock.Now())) {
		return nil
	}
	return rec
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

// EnsureSessionIdCookie recovers the session named by the session cookie of
// the request, as every other method that needs the session does on its own.
// It lets a host trigger the recovery early and learn about a failing session
// store: a failure to read the store, and a failure to renew an expired
// session, are returned. The text of the error names only the type of the
// store's error (see storeerr.Wrap). In every other case it returns nil,
// whether or not the request has a session. See restoreFrom for how the
// session is judged, when the cookie is cleared and when the grants of the
// session are revoked.
//
// It does nothing while server-side sessions are off or before the accessor
// holds a request.
func (s *UserSession) EnsureSessionIdCookie(ctx context.Context) error {
	return s.restoreFrom(ctx)
}

// RemoveSessionIdCookie ends the session of the request: the session cookie
// is cleared while server-side sessions are enabled, and for the rest of the
// request this instance neither restores the session nor continues it when a
// user signs in. The session record is kept.
func (s *UserSession) RemoveSessionIdCookie() error {
	if s.enabled {
		s.clearSessionCookie()
	}
	s.session = ""
	s.clients = nil
	s.signedInSubject = ""
	s.restoreDone = true
	s.restoreErr = nil
	s.removed = true
	return nil
}

// restore lazily recovers the session of the current request, see
// restoreFrom. A failure is logged there and the request goes on without a
// session.
func (s *UserSession) restore() {
	if s.accessor == nil {
		return
	}
	request := s.accessor.Request()
	if request == nil {
		return
	}
	_ = s.restoreFrom(request.Context())
}

// restoreFrom recovers the session referenced by the session cookie of the
// current request, reading the store with ctx. The recovered session is
// adopted only when the request carries an authenticated user whose subject
// is the session's subject.
//
// A request without an authenticated user is treated as having no session
// without reading the store, and a cookie that names a session is kept (a
// cookie that cannot be unprotected is still cleared by readSessionCookie): a
// cross-site request, which does not carry the host's authentication cookie,
// must not be able to clear the session cookie of the browser. An
// authenticated request is treated as having no session, and the cookie is
// cleared, when its subject is not the session's subject or the session
// record is missing or expired; a missing or expired record is logged as a
// warning, without the session id, since signing out will not notify any
// relying party. When the subject is not the session's subject and the
// revocation is on (SetSessionGrantRevoker), the grants of the session are
// revoked before the cookie is cleared. A failure to read the store is logged
// and returned, and the cookie is kept.
//
// While the revocation is on, an expired record is compared with the
// request's subject before the cookie is touched, see retainExpiredSession:
// for the record's own subject within the expired session retention the
// record is renewed, the cookie is written again and the session is adopted
// with its recorded clients, so that authorization binds new grants to it and
// signing out notifies its relying parties; a failure to renew it adopts
// nothing, keeps the cookie, is logged and returned. For the own subject past
// the retention the session is not adopted, the warning is logged and the
// cookie is kept; for another subject the session's grants are revoked, the
// warning is logged and the cookie is cleared.
//
// An instance judges the session once. A failure to read the store and a
// request without an authenticated user or without a request at all are no
// judgement: the next call tries again. Once the session is adopted, the
// clients AddClientId recorded before in the request are written to it, see
// recordClients, so that they are notified at logout like those recorded
// later. A failure to renew is a judgement, and is returned again.
func (s *UserSession) restoreFrom(ctx context.Context) error {
	if s.session != "" || s.restoreDone {
		return s.restoreErr
	}
	if !s.enabled || s.store == nil || s.accessor == nil || s.accessor.Request() == nil {
		return nil
	}
	sessionID := s.readSessionCookie()
	if sessionID == "" {
		s.restoreDone = true
		return nil
	}

	subjectId := extensions.GetSubjectIdFromPrincipal(s.GetUser())
	if subjectId == "" {
		return nil
	}

	rec, err := s.store.GetSession(ctx, sessionID)
	if err != nil && !errors.Is(err, sessionpkg.ErrSessionNotFound) {
		if s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("restore session: cannot load session", storeerr.Attr(err))
		}
		return storeerr.Wrap("load session", err)
	}

	s.restoreDone = true
	unrecorded := s.clients
	if err != nil || rec == nil {
		s.dropLostSession("not_found")
		return nil
	}
	if s.clock != nil && rec.IsExpired(s.clock.Now()) {
		if s.revoker != nil {
			s.restoreErr = s.retainExpiredSession(ctx, sessionID, rec, subjectId)
			s.recordClients(ctx, unrecorded)
			return s.restoreErr
		}
		s.dropLostSession("expired")
		return nil
	}

	if subjectId != rec.SubjectID {
		s.revokeOnSubjectChange(ctx, sessionID, rec, subjectId)
		s.clearSessionCookie()
		return nil
	}

	s.adoptRecorded(rec.SessionID, rec.ClientIDs)
	s.syncStateCookie(rec)
	s.recordClients(ctx, unrecorded)
	return nil
}

// recordClients adds clients, which AddClientId kept in memory only because
// the session could not be restored yet, to the session just restored. It
// does nothing when no session was adopted: the session the cookie names may
// be another user's. A failure to write a client is logged by AddClientId and
// does not fail the restore: the session keeps its recorded clients, and the
// client stays in the client list of this instance, but signing out does not
// notify it.
func (s *UserSession) recordClients(ctx context.Context, clients []string) {
	if s.session == "" {
		return
	}
	for _, clientId := range clients {
		if !utils.Contains(s.clients, clientId) {
			_ = s.AddClientId(ctx, clientId)
		}
	}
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
// error type is logged and the wrapped error is returned. When the record has
// disappeared since it was read, the session is dropped as one whose record
// is missing. For the own subject past the retention, which only a replayed
// cookie reaches, the session is not adopted and the cookie is kept. For
// another subject the session's grants are revoked first and the cookie is
// cleared after.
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
	// The renewal failure reads "restore session: renew expired session:
	// <type of the store's error>" (storeerr.Wrap): the store's error text
	// may repeat the session id it was given.
	if err := s.continueSession(ctx, true, sessionID, rec, now); err != nil {
		if errors.Is(err, sessionpkg.ErrSessionNotFound) {
			s.dropLostSession("not_found")
			return nil
		}
		if s.logger != nil {
			s.logger.Warn("restore session: cannot renew the expired session", storeerr.Attr(err))
		}
		return err
	}
	return nil
}

// SetSessionGrantRevoker makes the user session revoke the grants of the
// browser session it finds in the session cookie when a different subject
// signs in on that session: when a session is created, and when a request's
// authenticated subject does not match the session it carries. It takes
// effect only while server-side sessions are enabled; a nil revoker turns it
// off, and the protector is then ignored.
//
// With a revoker set, the same subject signing in again continues the
// session even when its record has expired (see CreateSessionId), the session
// cookie outlives the session record by ExpiredSessionRetention (see
// writeSessionCookie), a restored session whose record expired keeps the
// cookie for its own subject and is revoked for another one (see
// restoreFrom), an authenticated request of the session's own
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

// loadFormerSession reads the session the request's session cookie names,
// before principal signs in, and applies revokeOnSubjectChange to it. An
// expired record still counts: its grants may outlive it, and the session
// store returns expired records as stored. A missing record or a store
// failure revokes nothing; the failure is logged, since the relying parties
// of a session that is not continued are not notified at logout.
//
// It returns the session id the cookie names and the record read for it, so
// that the caller can decide on the same read whether the sign-in continues
// that session. The record is nil when nothing was read: server-side sessions
// are off, the request carries no session cookie, the record is missing, the
// read failed, or this request already ended the session and the revocation
// is off, so that the record would serve no purpose.
func (s *UserSession) loadFormerSession(ctx context.Context, principal *claims.ClaimsPrincipal) (string, *sessionpkg.Record) {
	if !s.enabled || s.store == nil || (s.removed && s.revoker == nil) {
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
			s.logger.Warn("create session: cannot load the former session; signing out may not notify the relying parties of earlier sign-ins", storeerr.Attr(err))
		}
		return "", nil
	}
	s.revokeOnSubjectChange(ctx, sessionID, rec, extensions.GetSubjectIdFromPrincipal(principal))
	return sessionID, rec
}

// CreateSessionId establishes the session of principal signing in.
//
// While server-side sessions are enabled, a sign-in continues the session the
// session cookie names when its record belongs to the subject signing in and
// has not expired: the session id is kept, the record is renewed (Renewed and
// Expires move forward by one session lifetime, nothing else changes), the
// cookie is written again for the same session id and the clients recorded
// for the session become this instance's clients, so that a later logout
// notifies them too. While the grants of a browser session are revoked when
// another subject signs in on it (SetSessionGrantRevoker), an expired record
// is continued too. A session this request ended (RemoveSessionIdCookie) is
// never continued. A failure to renew the record fails the sign-in: starting
// a new session instead would silently lose the logout notification of the
// relying parties signed in so far. When the record has disappeared since it
// was read, or the former session cannot be read, a new session is created
// and a warning is logged. A session store failure is returned with a text
// naming only the type of the store's error (see storeerr.Wrap).
//
// In every other case, and whenever server-side sessions are off, a new
// session id is created. While server-side sessions are enabled the new
// session starts without clients, whatever session the request held before.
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
	s.restoreErr = nil
	formerID, former := s.loadFormerSession(ctx, principal)
	s.user = principal

	if s.clock != nil && !s.removed && sessionContinues(former, subjectID) {
		now := s.clock.Now()
		if s.revoker != nil || !former.IsExpired(now) {
			err := s.continueSession(ctx, false, formerID, former, now)
			if err == nil {
				s.signedInSubject = subjectID
				return s.session, nil
			}
			if !errors.Is(err, sessionpkg.ErrSessionNotFound) {
				s.session = ""
				s.user = nil
				s.clients = nil
				return "", err
			}
			if s.logger != nil {
				s.logger.Warn("create session: the former session no longer exists; signing out may not notify the relying parties of earlier sign-ins")
			}
		}
	}

	if s.enabled {
		// The clients of the session this request held before belong to that
		// session, also when the new one cannot be recorded.
		s.clients = nil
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
			return "", storeerr.Wrap("create session", err)
		}
		s.writeSessionCookie(s.session)
	}

	s.signedInSubject = subjectID
	return s.session, nil
}

// continueSession renews the record rec of the session sessionID at now
// through session.Store.RenewSession (Renewed and Expires move forward by one
// session lifetime, nothing else changes), then adopts the session with the
// clients of the renewed record and writes the session cookie again. The
// renewal is atomic in the store and returns the record as stored, so a client
// id appended concurrently by AddClientID after rec was read is kept and
// adopted. A failure to renew, also because the record has disappeared since
// it was read (the store reports ErrSessionNotFound, which errors.Is finds in
// the returned error), changes nothing and is returned through storeerr.Wrap:
// its text names the operation ("restore session: renew expired session" when
// expired, for session restore, and "create session: renew session"
// otherwise, for sign-in) and only the type of the store's error, which may
// repeat the session id.
func (s *UserSession) continueSession(ctx context.Context, expired bool, sessionID string, rec *sessionpkg.Record, now time.Time) error {
	renewed, err := s.store.RenewSession(ctx, sessionID, now, now.Add(s.lifetime))
	if err != nil {
		if expired {
			return storeerr.Wrap("restore session: renew expired session", err)
		}
		return storeerr.Wrap("create session: renew session", err)
	}
	clients := rec.ClientIDs
	if renewed != nil {
		clients = renewed.ClientIDs
	}
	s.adoptRecorded(sessionID, clients)
	s.writeSessionCookie(s.session)
	return nil
}

// adoptRecorded makes sessionID the session of this instance, with the clients
// its record holds.
func (s *UserSession) adoptRecorded(sessionID string, clients []string) {
	s.session = sessionID
	s.clients = append([]string(nil), clients...)
	s.recordedSession = sessionID
	s.recordedClients = append([]string(nil), clients...)
}

// isRecorded reports whether the record of the current session held clientId
// when this request read or renewed it.
func (s *UserSession) isRecorded(clientId string) bool {
	return s.recordedSession == s.session && utils.Contains(s.recordedClients, clientId)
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
// expiry. A client the record held when this request read or renewed it is not
// written again. A renewal (session.Store.RenewSession) changes only the
// record's times, so a client id recorded here concurrently with a renewal of
// the same session is not lost. While the session store cannot be read,
// clientId is kept in memory only and is written once a later call in the
// request restores the session, see recordClients.
func (s *UserSession) AddClientId(ctx context.Context, clientId string) error {
	s.restore()
	if !utils.Contains(s.clients, clientId) {
		s.clients = append(s.clients, clientId)
	}

	if s.enabled && s.store != nil && s.session != "" && !s.isRecorded(clientId) {
		if err := s.store.AddClientID(ctx, s.session, clientId); err != nil && s.logger != nil {
			// The error type only: the store's error text may repeat the
			// session id it was given.
			s.logger.Warn("failed to persist client id to session store",
				slog.String("clientId", clientId),
				storeerr.Attr(err),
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
