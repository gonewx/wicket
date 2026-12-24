// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
)

func TestDefaultClaimsServiceSelectsByRegistration(t *testing.T) {
	t.Parallel()

	resources := scopedResources([]string{"email", "iss", "sid"}, []string{"role", "cnf", "sid"}, []string{"tenant"})
	subject := principal(append(aliceClaims(), newClaim("sid", "s1"))...)
	svc := NewClaimsService()

	access, err := svc.GetAccessTokenClaims(subject, resources, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"sub", "auth_time", "amr", "amr", "acr", "role", "role", "tenant"}, claimTypes(access))

	for _, all := range []bool{true, false} {
		identity, err := svc.GetIdentityTokenClaims(subject, resources, all, nil)
		require.NoError(t, err)
		require.Equal(t, []string{"sub", "auth_time", "amr", "amr", "acr", "email"}, claimTypes(identity))
	}
}

func TestDefaultClaimsServiceWithoutSubject(t *testing.T) {
	t.Parallel()

	svc := NewClaimsService()
	access, err := svc.GetAccessTokenClaims(nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, access)
	identity, err := svc.GetIdentityTokenClaims(nil, nil, true, nil)
	require.NoError(t, err)
	require.Empty(t, identity)
}

func claimTypes(list []*claims.Claim) []string {
	out := []string{}
	for _, c := range list {
		out = append(out, c.Type)
	}
	return out
}
