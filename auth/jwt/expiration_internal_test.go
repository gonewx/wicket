// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"testing"
	"time"

	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
)

// TestTokenExpirationHonoursPresence covers DW-240: for a jwx-backed token the
// exp claim's presence, not its value, decides whether Expires is recorded, so
// a present exp that reads as the zero time is still reported. jwx refuses to
// parse such a value off the wire, so the token is built in memory.
func TestTokenExpirationHonoursPresence(t *testing.T) {
	t.Parallel()

	present := jwxjwt.New()
	require.NoError(t, present.Set(jwxjwt.ExpirationKey, time.Time{}))
	exp, ok := tokenExpiration(&validatedToken{token: present})
	require.True(t, ok)
	require.True(t, exp.IsZero())

	_, ok = tokenExpiration(&validatedToken{token: jwxjwt.New()})
	require.False(t, ok)
}
