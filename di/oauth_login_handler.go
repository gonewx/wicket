// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"log/slog"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
)

// errNoUserIdentifier fails a login that does not tell who the user is.
var errNoUserIdentifier = errors.New("oauth: the login has no user identifier: OnCreatingTicket must add a NameIdentifier or sub claim holding a string")

// oauthLoginHandler serves the logins added with AddOAuthLogin. It issues a
// ticket only for a user with an identifier.
type oauthLoginHandler struct {
	*oauthcore.Handler[*oauthcore.Options]
}

func newOAuthLoginHandler(monitor optspkg.OptionsMonitor[*oauthcore.Options], logger *slog.Logger, clock services.SystemClock) *oauthLoginHandler {
	h := &oauthLoginHandler{oauthcore.NewHandler(monitor, logger, clock)}
	h.Override(h)
	return h
}

// CreateTicket lets OnCreatingTicket identify the user and refuses the login
// when it has not.
func (h *oauthLoginHandler) CreateTicket(identity *claims.ClaimsIdentity, properties *auth.Properties, tokens *oauth.TokenResponse) (*auth.Ticket, error) {
	ticket, err := h.Handler.CreateTicket(identity, properties, tokens)
	if err != nil {
		return nil, err
	}
	if ticket == nil || !identifiesUser(ticket.Principal) {
		return nil, errNoUserIdentifier
	}
	return ticket, nil
}

// identifiesUser reports whether principal has a NameIdentifier or a sub claim
// whose value is a string that is not blank.
func identifiesUser(principal *claims.ClaimsPrincipal) bool {
	for _, claimType := range []string{claims.NameIdentifier, wicket.JwtClaimTypesSubject} {
		if claim := principal.FindFirst(claimType); claim != nil {
			if value, ok := claim.Value.(string); ok && strings.TrimSpace(value) != "" {
				return true
			}
		}
	}
	return false
}
