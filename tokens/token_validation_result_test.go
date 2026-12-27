// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokens_test

import (
	"reflect"
	"testing"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/tokens"
)

func TestClaimsKeepEveryValueOfAType(t *testing.T) {
	t.Parallel()

	claim := func(name, value string) *claims.Claim {
		return claims.NewClaim(claims.WithClaimType(name), claims.WithClaimValue(value))
	}
	result := tokens.NewTokenValidationResult()
	result.ClaimsIdentity = claims.NewClaimsIdentity(claims.WithClaims([]*claims.Claim{
		claim("role", "a"), claim("sub", "alice"), claim("role", "b"), claim("role", "c"),
	}))

	want := map[string]any{"sub": "alice", "role": []any{"a", "b", "c"}}
	if got := result.Claims(); !reflect.DeepEqual(got, want) {
		t.Errorf("claims %v, want %v", got, want)
	}
}
