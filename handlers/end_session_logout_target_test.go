// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
)

// A host's own request validator may let a hint pass that the default one
// refuses. A hint that is not one of the user belongs to an unknown session.
// Server-side sessions are off, so that a missing sid alone would not do.
func TestLogoutTargetOfAnUnfitHint(t *testing.T) {
	user := claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("bob"))}),
	)))
	hint := func(subject string) string {
		token := jwt.New()
		require.NoError(t, token.Set(jwt.SubjectKey, subject))
		require.NoError(t, token.Set(wicket.JwtClaimTypesSessionId, "sid"))
		signed, err := jwt.Sign(token, jwt.WithInsecureNoSignature())
		require.NoError(t, err)
		return string(signed)
	}
	session, unknown := "sid", ""
	for name, tc := range map[string]struct {
		hint string
		want *string
	}{
		"the user":     {hint: hint("bob"), want: &session},
		"another user": {hint: hint("alice"), want: &unknown},
		"not a token":  {hint: "not-a-token", want: &unknown},
		"no hint":      {},
	} {
		t.Run(name, func(t *testing.T) {
			handler := NewEndSessionHandler(nil, nil, config_options.NewWicketOptions(), nil)

			target := handler.logoutTarget(user, tc.hint)

			require.Equal(t, "bob", target.SubjectId)
			require.Equal(t, tc.want, target.HintSessionId)
		})
	}
}
