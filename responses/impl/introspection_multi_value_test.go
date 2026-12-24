// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// Every value of a repeated claim is reported.
func TestIntrospectionResponseKeepsEveryValueOfAClaim(t *testing.T) {
	t.Parallel()

	claim := func(name string, value any) *claims.Claim {
		return claims.NewClaim(claims.WithClaimType(name), claims.WithClaimValue(value))
	}
	response := NewIntrospectionResponseGenerator(slog.New(slog.DiscardHandler)).Handle(context.Background(),
		&validators_models.IntrospectionRequestValidationResult{
			IsActive: true,
			Api:      &storage_models.ApiResource{Scopes: []string{"api"}},
			Claims: []*claims.Claim{
				claim(wicket.JwtClaimTypesScope, "api"),
				claim(wicket.JwtClaimTypesAudience, "api1"),
				claim(wicket.JwtClaimTypesAudience, "api2"),
				claim("role", "admin"),
				claim("role", "suspended"),
				claim("role", "reader"),
				claim(wicket.JwtClaimTypesSubject, "bob"),
			},
		})

	require.Equal(t, []any{"api1", "api2"}, response[wicket.JwtClaimTypesAudience])
	require.Equal(t, []any{"admin", "suspended", "reader"}, response["role"])
	require.Equal(t, "bob", response[wicket.JwtClaimTypesSubject])
}
