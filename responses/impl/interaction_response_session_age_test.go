// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestOlderThan(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		at    int64
		limit int
		want  bool
	}{
		{now.Unix(), 0, false}, {now.Unix() - 1, 0, true}, {now.Unix() - 60, 60, false}, {now.Unix() - 61, 60, true},
		{now.Unix() + 60, 0, false}, {0, 3600, true},
		{0, 9223372036, false}, {0, 9223372037, false}, {0, math.MaxInt64, false},
	} {
		require.Equal(t, tc.want, olderThan(now, tc.at, tc.limit), "%+v", tc)
	}
}

// TestSessionAgeWithoutRecordedLogins: a generator that records no logins
// reads the same types of auth_time.
func TestSessionAgeWithoutRecordedLogins(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	g := &AuthorizeInteractionResponseGenerator{clock: sessionAgeClock{now}}
	for _, authTime := range []any{int(now.Unix() - 10), now.Unix() - 10, float64(now.Unix() - 10), "1799999990"} {
		req := &validators_models.ValidatedAuthorizeRequest{ValidatedRequest: &validators_models.ValidatedRequest{Subject: claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
			claims.WithClaims([]*claims.Claim{{Type: wicket.JwtClaimTypesAuthenticationTime, Value: authTime}}))))}}
		require.False(t, g.sessionOlderThan(req, 10), "%T", authTime)
		require.True(t, g.sessionOlderThan(req, 9), "%T", authTime)
		require.False(t, g.sessionOlderThan(req, math.MaxInt64), "%T", authTime)
	}
}

// TestUnusableTimeWithoutRecordedLogins: a time far ahead, such as one in
// milliseconds, is unknown whatever its type.
func TestUnusableTimeWithoutRecordedLogins(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	g := &AuthorizeInteractionResponseGenerator{clock: sessionAgeClock{now}}
	for _, authTime := range []any{
		int(now.UnixMilli()), now.UnixMilli(), float64(now.UnixMilli()), "1800000000000", now.Unix() + 86401, 0, -1, "yesterday", nil,
	} {
		req := &validators_models.ValidatedAuthorizeRequest{ValidatedRequest: &validators_models.ValidatedRequest{Subject: claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
			claims.WithClaims([]*claims.Claim{{Type: wicket.JwtClaimTypesAuthenticationTime, Value: authTime}}))))}}
		require.True(t, g.sessionOlderThan(req, 3600), "%T %v", authTime, authTime)
	}
}

type sessionAgeClock struct{ now time.Time }

func (c sessionAgeClock) Now() time.Time { return c.now }
