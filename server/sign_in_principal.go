// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/authtime"
	"github.com/gonewx/wicket/internal/storeerr"
)

var (
	// ErrSignInWithoutSubject refuses to sign in a principal whose first
	// identity has no sub claim with a text.
	ErrSignInWithoutSubject = errors.New("sign-in: the principal has no sub claim")

	// ErrSignInAuthenticationTime refuses to sign in a principal whose
	// auth_time is not a positive number of seconds since the epoch, or lies
	// more than a day ahead, as one in milliseconds does.
	ErrSignInAuthenticationTime = errors.New("sign-in: auth_time is not a time in seconds since the epoch")
)

// signInPrincipal checks the principal of a login and returns the one to
// write: with a single auth_time of type int64, and with the auth_time and idp
// that can be told when the host left them out. The principal of the host is
// not changed; it is returned itself when there is nothing to do.
func (s *WicketAuthenticationService) signInPrincipal(request *http.Request, response http.ResponseWriter, scheme string, principal *claims.ClaimsPrincipal) (*claims.ClaimsPrincipal, error) {
	subject := subjectOf(principal)
	if subject == "" {
		return nil, ErrSignInWithoutSubject
	}
	identity := principal.Identities[0]
	list := identity.Claims()
	changed := false

	if given := identity.FindAll(wicket.JwtClaimTypesAuthenticationTime); len(given) > 0 {
		seconds, ok := authtime.Seconds(given[0].Value)
		if !ok || authtime.TooLate(seconds, s.now()) {
			return nil, ErrSignInAuthenticationTime
		}
		if value, plain := given[0].Value.(int64); !plain || value != seconds || len(given) > 1 {
			first := *given[0]
			first.Value = seconds
			list, changed = replaceClaim(list, &first), true
		}
	} else if seconds, ok := s.missingAuthenticationTime(request, response, scheme, subject); ok {
		list, changed = replaceClaim(list, &claims.Claim{Type: wicket.JwtClaimTypesAuthenticationTime, Value: seconds}), true
	}

	if !hasText(identity, wicket.JwtClaimTypesIdentityProvider) {
		if provider := s.externalSchemeOf(identity); provider != "" {
			list, changed = replaceClaim(list, &claims.Claim{Type: wicket.JwtClaimTypesIdentityProvider, Value: provider}), true
		}
	}

	if !changed {
		return principal, nil
	}
	completed := claims.NewClaimsIdentity(
		claims.WithAuthenticationType(identity.AuthenticationType()),
		claims.WithNameClaimType(identity.NameClaimType),
		claims.WithRoleClaimType(identity.RoleClaimType),
		claims.WithClaims(list),
	)
	return &claims.ClaimsPrincipal{Identities: append([]*claims.ClaimsIdentity{completed}, principal.Identities[1:]...)}, nil
}

// missingAuthenticationTime decides about a login whose auth_time the host did
// not give. Only when nobody is logged in is it taken for an authentication
// now: a host that writes the ticket of a logged-in user again, to change a
// role for example, did not authenticate the user.
func (s *WicketAuthenticationService) missingAuthenticationTime(request *http.Request, response http.ResponseWriter, scheme, subject string) (int64, bool) {
	if s.schemes != nil {
		if def := s.schemes.GetDefaultSignInScheme(); def != nil {
			scheme = def.Name
		}
	}
	result, err := s.inner.Authenticate(request, response, scheme)
	var (
		seconds int64
		known   bool
		action  string
	)
	switch {
	case err != nil:
		action = "left out, the present session cannot be read"
	case result == nil || result.None || result.Failure != nil || result.Principal == nil || len(result.Principal.Identities) == 0:
		seconds, known, action = s.now().Unix(), true, "the current time, nobody is logged in"
	case subjectOf(result.Principal) != subject:
		action = "left out, another user is logged in"
	default:
		if seconds, known = authtime.Of(result.Principal, s.now()); known {
			action = "kept from the present session of the user"
		} else {
			action = "left out, the present session of the user has none"
		}
	}
	if s.logger != nil {
		s.logger.Debug("sign-in: the host gave no auth_time", slog.String("auth_time", action))
	}
	return seconds, known
}

// externalSchemeOf returns the authentication type of identity when it names
// an external login scheme, and "" otherwise: that a login was local cannot be
// told from the principal.
func (s *WicketAuthenticationService) externalSchemeOf(identity *claims.ClaimsIdentity) string {
	name := identity.AuthenticationType()
	if s.schemes == nil || name == "" {
		return ""
	}
	external, err := s.schemes.GetRequestHandlerSchemes()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("sign-in: cannot read the external schemes, the idp stays unknown", storeerr.Attr(err))
		}
		return ""
	}
	for _, scheme := range external {
		if scheme != nil && scheme.Name == name {
			return name
		}
	}
	return ""
}

func (s *WicketAuthenticationService) now() time.Time {
	if s.clock == nil {
		return time.Now()
	}
	return s.clock.Now()
}

// subjectOf returns the sub of the first identity, or "" when it is not a text.
func subjectOf(principal *claims.ClaimsPrincipal) string {
	if principal == nil || len(principal.Identities) == 0 {
		return ""
	}
	claim := principal.Identities[0].FindFirst(wicket.JwtClaimTypesSubject)
	if claim == nil {
		return ""
	}
	subject, _ := claim.Value.(string)
	return subject
}

func hasText(identity *claims.ClaimsIdentity, claimType string) bool {
	return slices.ContainsFunc(identity.FindAll(claimType), func(claim *claims.Claim) bool {
		text, _ := claim.Value.(string)
		return text != ""
	})
}

// replaceClaim returns a copy of list in which claim takes the place of all
// claims of its type.
func replaceClaim(list []*claims.Claim, claim *claims.Claim) []*claims.Claim {
	replaced := make([]*claims.Claim, 0, len(list)+1)
	for _, present := range list {
		if present != nil && present.Type != claim.Type {
			replaced = append(replaced, present)
		}
	}
	return append(replaced, claim)
}
