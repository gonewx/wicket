// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package core

import (
	"net/http"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/oauth"
	"github.com/gonewx/wicket/claims"
)

// CreatingTicketContext is the context of the OnCreatingTicket event. It embeds
// ResultContext only to share the request, scheme, options, Principal and
// Properties; its Result is never read, so Fail, NoResult and Success do
// not affect ticket issuance. Return an error from
// OnCreatingTicket to veto the sign-in.
type CreatingTicketContext[T oauth.Options[T]] struct {
	*authevents.ResultContext[T]

	User string

	TokenResponse *oauth.TokenResponse

	Backchannel *http.Client
}

func NewCreatingTicketContext[T oauth.Options[T]](
	principal *claims.ClaimsPrincipal,
	properties *auth.Properties,
	r *http.Request,
	w http.ResponseWriter,
	scheme *auth.Scheme,
	options T,
	backchannel *http.Client,
	tokens *oauth.TokenResponse,
	user string,
) (*CreatingTicketContext[T], error) {
	if backchannel == nil {
		return nil, wicket.ArgumentNullException
	}
	if tokens == nil {
		return nil, wicket.ArgumentNullException
	}
	c := &CreatingTicketContext[T]{
		ResultContext: authevents.NewResultContext(r, w, scheme, options),
		TokenResponse: tokens,
		Backchannel:   backchannel,
		User:          user,
	}

	c.ResultContext.Principal = principal
	c.ResultContext.SetProperties(properties)

	return c, nil
}

func (c *CreatingTicketContext[T]) AccessToken() string {
	return c.TokenResponse.AccessToken
}

func (c *CreatingTicketContext[T]) TokenType() string {
	return c.TokenResponse.TokenType
}

func (c *CreatingTicketContext[T]) RefreshToken() string {
	return c.TokenResponse.RefreshToken
}

// ExpiresIn returns the access token lifetime given by TokenResponse.ExpiresIn.
// Usable values are, ignoring surrounding white space, non-negative integers
// and JSON numbers with an integral value (3600.0, 3.6e3) of at most 9223372036
// seconds, the most a time.Duration holds. A zero lifetime is non-nil. It
// returns nil for any other value, including a missing or blank one. The rule
// is the one that decides whether expires_at is saved when SaveTokens is set,
// and expires_at is the time of saving plus this lifetime, to the second.
func (c *CreatingTicketContext[T]) ExpiresIn() *time.Duration {
	lifetime, ok := parseExpiresIn(c.TokenResponse.ExpiresIn)
	if !ok {
		return nil
	}
	return &lifetime
}

func (c *CreatingTicketContext[T]) Identity() *claims.ClaimsIdentity {
	id, ok := c.Principal.Identity().(*claims.ClaimsIdentity)
	if !ok {
		return nil
	}
	return id
}

func (c *CreatingTicketContext[T]) RunClaimActions() {
	c.RunClaimActionsWithData(c.User)
}

func (c *CreatingTicketContext[T]) RunClaimActionsWithData(userData string) {
	for _, action := range c.Options.ClaimActions() {
		issuer := c.Options.ClaimsIssuer()
		if issuer == "" {
			issuer = c.Scheme.Name
		}
		action.Run(userData, c.Identity(), issuer)
	}
}
