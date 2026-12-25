// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"errors"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestRewrittenTicketIsNoLogin(t *testing.T) {
	t.Parallel()
	for _, requirement := range loginRequirements {
		t.Run(requirement.name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				authenticated := time.Now().Unix()
				s.authenticate("alice")
				time.Sleep(2 * time.Minute)

				authTime := func() any {
					answered := s.start(nil)
					s.requireCode(answered)
					return s.redeem(answered.code)["auth_time"]
				}

				entered := s.startAtLogin(requirement.extra)
				time.Sleep(time.Second)
				a.NoError(s.signIn(ticketOf("alice", nil, "local")))
				s.requireLoginRequired(s.open(entered.returnUrl))
				a.EqualValues(authenticated, authTime())

				entered = s.startAtLogin(requirement.extra)
				time.Sleep(time.Second)
				a.NoError(s.signIn(ticketOf("alice", authenticated, "local")))
				s.requireLoginRequired(s.open(entered.returnUrl))
				a.EqualValues(authenticated, authTime())

				entered = s.startAtLogin(requirement.extra)
				time.Sleep(time.Second)
				a.NoError(s.signIn(ticketOf("bob", nil, "local")))
				s.requireLoginRequired(s.open(entered.returnUrl))
				_, reason := s.lastRefusal()
				a.Equal("auth_time unknown", reason)
				a.Nil(authTime())
			})
		})
	}
}

// TestHostThatOnlyNamesTheUser is a host that signs in with sub alone.
func TestHostThatOnlyNamesTheUser(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		a := require.New(t)
		a.NoError(s.signIn(ticketOf("alice", nil, "")))
		loggedIn := time.Now().Unix()
		answered := s.start(loginParameters(maxAgeParameter, "3600"))
		s.requireCode(answered)
		a.EqualValues(loggedIn, s.redeem(answered.code)["auth_time"])

		entered := s.startAtLogin(loginParameters(promptParameter, "login"))
		time.Sleep(time.Second)
		a.NoError(s.signIn(ticketOf("alice", nil, "")))
		s.requireLoginRequired(s.open(entered.returnUrl))

		// Logging out first helps.
		s.signOut()
		entered = s.startAtLogin(loginParameters(promptParameter, "login"))
		a.NoError(s.signIn(ticketOf("alice", nil, "")))
		s.requireCode(s.open(entered.returnUrl))
	})
}

func TestIdentityProviderOfTheSession(t *testing.T) {
	t.Parallel()
	restrictions := map[string]struct {
		client  func(*storage_models.Client)
		extra   url.Values
		accepts map[string]bool
	}{
		"none": {accepts: map[string]bool{"": true, "local": true, "external": true}},
		"requested provider": {
			extra:   loginParameters(wicket.AuthorizeRequestAcrValues, "idp:external"),
			accepts: map[string]bool{"external": true},
		},
		"allowed providers": {
			client:  func(c *storage_models.Client) { c.IdentityProviderRestrictions = []string{"external"} },
			accepts: map[string]bool{"external": true},
		},
		"no local login": {
			client:  func(c *storage_models.Client) { c.EnableLocalLogin = false },
			accepts: map[string]bool{"external": true},
		},
		"local only": {
			client:  func(c *storage_models.Client) { c.IdentityProviderRestrictions = []string{"local"} },
			accepts: map[string]bool{"local": true},
		},
	}
	for name, restriction := range restrictions {
		for _, idp := range []string{"", "local", "external"} {
			for _, form := range parameterForms {
				t.Run(name+"/"+idp+"/"+string(form), func(t *testing.T) {
					t.Parallel()
					inBubble(t, sceneOptions{form: form, client: restriction.client}, func(t *testing.T, s *loginScene) {
						require.NoError(t, s.signIn(ticketOf("alice", time.Now().Unix(), idp)))
						first := s.start(restriction.extra)
						if restriction.accepts[idp] {
							s.requireCode(first)
							return
						}
						s.requirePage(first, "login")
						require.NoError(t, s.signIn(ticketOf("alice", time.Now().Unix(), idp)))
						second := s.open(first.returnUrl)
						if idp != "" {
							// A known provider that does not match is left to
							// the login page, as before.
							s.requirePage(second, "login")
							return
						}
						s.requireLoginRequired(second)
						_, reason := s.lastRefusal()
						require.Equal(t, "no idp", reason)
					})
				})
			}
		}
	}
}

func TestTicketsOfEarlierVersions(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				a := require.New(t)

				// No sub: once to the login page, never a code.
				s.plant(ticketOf("", time.Now().Unix(), "local"))
				entered := s.startAtLogin(nil)
				s.requireLoginRequired(s.open(entered.returnUrl))
				s.requireLoginRequired(s.start(loginParameters(promptParameter, "none")))
				entered = s.startAtLogin(nil)
				s.authenticate("alice")
				s.requireCode(s.open(entered.returnUrl))

				// No usable time: enough as long as nobody asks for it.
				for _, authTime := range []any{nil, time.Now().UnixMilli(), "2026-12-25T00:00:00Z", 0} {
					s.plant(ticketOf("alice", authTime, "local"))
					s.requireCode(s.start(nil))
					limited := s.startAtLogin(loginParameters(maxAgeParameter, "3600"))
					s.requireLoginRequired(s.open(limited.returnUrl))
					_, reason := s.lastRefusal()
					a.Equal("auth_time unknown", reason)
				}

				// Other numeric types are read.
				for _, authTime := range []any{int(time.Now().Unix()), float64(time.Now().Unix())} {
					s.plant(ticketOf("alice", authTime, "local"))
					s.requireCode(s.start(loginParameters(maxAgeParameter, "3600")))
				}
			})
		})
	}
}

func TestSignInRefusesUnusableTickets(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		a := require.New(t)
		a.Error(s.signIn(ticketOf("", time.Now().Unix(), "local")))
		a.Error(s.signIn(ticketOf("alice", time.Now().UnixMilli(), "local")))
		a.Error(s.signIn(ticketOf("alice", "2026-12-25", "local")))
		a.Zero(s.tickets.count())
	})
}

// corporateSchemes lists an external scheme until it fails.
type corporateSchemes struct {
	auth.SchemeProvider
	failing bool
}

func (s *corporateSchemes) GetRequestHandlerSchemes() ([]*auth.Scheme, error) {
	if s.failing {
		return nil, errors.New("schemes unavailable")
	}
	return []*auth.Scheme{auth.NewScheme("corporate", "handler")}, nil
}

func TestSignInWhileTheHostCannotBeRead(t *testing.T) {
	t.Parallel()

	t.Run("external schemes", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{client: func(c *storage_models.Client) { c.EnableLocalLogin = false }}, func(t *testing.T, s *loginScene) {
			a := require.New(t)
			schemes := &corporateSchemes{}
			s.schemes = func(inner auth.SchemeProvider) auth.SchemeProvider {
				schemes.SchemeProvider = inner
				return schemes
			}
			ticket := func() *claims.ClaimsPrincipal {
				identity := claims.NewClaimsIdentity(claims.WithAuthenticationType("corporate"), claims.WithClaims([]*claims.Claim{
					{Type: wicket.JwtClaimTypesSubject, Value: "alice"},
					{Type: wicket.JwtClaimTypesAuthenticationTime, Value: time.Now().Unix()},
				}))
				return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity))
			}
			a.NoError(s.signIn(ticket()))
			s.requireCode(s.start(nil))

			schemes.failing = true
			s.logs.reset()
			a.NoError(s.signIn(ticket()))
			a.Equal(2, s.tickets.count())
			a.NotEmpty(s.logs.find(slog.LevelWarn, "external schemes"))
			entered := s.startAtLogin(nil)
			a.NoError(s.signIn(ticket()))
			s.requireLoginRequired(s.open(entered.returnUrl))
			_, reason := s.lastRefusal()
			a.Equal("no idp", reason)
		})
	})

	t.Run("present session", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
			a := require.New(t)
			s.tickets.failReads(errors.New("tickets unavailable"))
			a.NoError(s.signIn(ticketOf("alice", nil, "local")))
			s.tickets.failReads(nil)
			a.Equal(1, s.tickets.count())
			a.NotEmpty(s.logs.find(slog.LevelDebug, "auth_time"))
			for _, record := range s.logs.find(slog.LevelDebug, "auth_time") {
				a.NotContains(record.String(), "alice")
			}

			// The time is unknown: enough for a request that does not ask.
			answered := s.start(nil)
			s.requireCode(answered)
			a.NotContains(s.redeem(answered.code), "auth_time")
			limited := s.startAtLogin(loginParameters(maxAgeParameter, "3600"))
			s.requireLoginRequired(s.open(limited.returnUrl))
			_, reason := s.lastRefusal()
			a.Equal("auth_time unknown", reason)
		})
	})
}
