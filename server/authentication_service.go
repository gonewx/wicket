// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
)

// WicketAuthenticationService delegates authentication operations through the decorated service.
// input: request/response/scheme/properties -> behavior: forward to inner service -> output: auth result or error.
// While server-side sessions are enabled, signing in with the default sign-in
// scheme also establishes the user's server-side session (and writes the
// session cookie) through UserSession.CreateSessionId once the inner sign-in
// succeeded, so hosts that only call SignIn get a session id (the ID token
// sid) and back-channel logout. When there is a scheme provider, an empty scheme
// counts as the default sign-in scheme only when the provider resolves one:
// otherwise the inner sign-in may return nil without signing anyone in, so no
// session is established. Hosts that also call CreateSessionId
// themselves keep a single session, since it is idempotent within a request.
//
// A principal signed in with the default sign-in scheme needs a sub
// (ErrSignInWithoutSubject) and, when it has an auth_time, one in seconds
// (ErrSignInAuthenticationTime). An auth_time the host leaves out is added as
// the current time when nobody is logged in and kept from the present session
// when the same user is; an idp it leaves out is added when the authentication
// type of the identity names an external scheme. A host should give both: the
// current time after an authentication, the original time when it writes the
// ticket again without one, and "local" or the name of the external scheme.
//
// Signing out of the default sign-out scheme also ends the user's server-side
// session cookie, so a later request cannot pick the ended session up again.
type WicketAuthenticationService struct {
	inner           auth.Service
	schemes         auth.SchemeProvider
	user            services.UserSession
	logger          *slog.Logger
	clock           services.SystemClock
	sessionsEnabled bool
}

func NewWicketAuthenticationService(
	decorator *wicket.Decorator[auth.Service],
	schemes auth.SchemeProvider,
	clock services.SystemClock,
	user services.UserSession,
	logger *slog.Logger,
	options *config_options.WicketOptions,
) *WicketAuthenticationService {
	service := &WicketAuthenticationService{schemes: schemes, user: user, logger: logger, clock: clock}
	if options != nil && options.ServerSideSessions != nil {
		service.sessionsEnabled = options.ServerSideSessions.Enabled
	}
	if decorator != nil {
		service.inner = decorator.Instance
	}
	return service
}

func (s *WicketAuthenticationService) Authenticate(request *http.Request, response http.ResponseWriter, scheme string) (*auth.Result, error) {
	if s.inner == nil {
		return auth.NoResult(), nil
	}
	return s.inner.Authenticate(request, response, scheme)
}

func (s *WicketAuthenticationService) Challenge(request *http.Request, response http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Challenge(request, response, scheme, properties)
}

func (s *WicketAuthenticationService) Forbid(request *http.Request, response http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Forbid(request, response, scheme, properties)
}

func (s *WicketAuthenticationService) SignIn(request *http.Request, response http.ResponseWriter, scheme string, principal *claims.ClaimsPrincipal, properties *auth.Properties) error {
	if s.inner == nil {
		return nil
	}
	toDefaultScheme := s.isDefaultSignInScheme(scheme)
	if toDefaultScheme {
		checked, err := s.signInPrincipal(request, response, scheme, principal)
		if err != nil {
			return err
		}
		principal = checked
	}
	if err := s.inner.SignIn(request, response, scheme, principal, properties); err != nil {
		return err
	}
	if !s.sessionsEnabled || s.user == nil || !toDefaultScheme {
		return nil
	}
	// The authentication cookie is already written; the host decides how to
	// present a failure to establish the session.
	if _, err := s.user.CreateSessionId(request.Context(), principal, properties); err != nil {
		return fmt.Errorf("sign-in: create session: %w", err)
	}
	return nil
}

func (s *WicketAuthenticationService) SignOut(request *http.Request, response http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if s.inner == nil {
		return nil
	}
	if s.user != nil && s.isDefaultSignOutScheme(scheme) {
		if err := s.user.RemoveSessionIdCookie(); err != nil && s.logger != nil {
			s.logger.Warn("sign-out: cannot remove the session cookie", slog.String("error", err.Error()))
		}
	}
	return s.inner.SignOut(request, response, scheme, properties)
}

// isDefaultSignInScheme reports whether scheme names the default sign-in
// scheme; signing in with any other scheme (such as a temporary external
// sign-in scheme) establishes no session. An empty scheme names the default
// only when one resolves; without a scheme provider it is taken as the default.
func (s *WicketAuthenticationService) isDefaultSignInScheme(scheme string) bool {
	if s.schemes == nil {
		return scheme == ""
	}
	def := s.schemes.GetDefaultSignInScheme()
	return def != nil && (scheme == "" || def.Name == scheme)
}

// isDefaultSignOutScheme reports whether scheme names the default sign-out
// scheme; signing out of any other scheme (such as a temporary external
// sign-in scheme) leaves the user's session alone.
func (s *WicketAuthenticationService) isDefaultSignOutScheme(scheme string) bool {
	if scheme == "" {
		return true
	}
	if s.schemes == nil {
		return false
	}
	def := s.schemes.GetDefaultSignOutScheme()
	return def != nil && def.Name == scheme
}
