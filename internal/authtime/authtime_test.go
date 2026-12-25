// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authtime_test

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/authtime"
)

func TestSeconds(t *testing.T) {
	type named int32
	for _, tc := range []struct {
		value any
		want  int64
	}{
		{1700000000, 1700000000}, {int64(1700000000), 1700000000}, {int32(17), 17}, {uint(17), 17}, {uint64(17), 17},
		{float64(1700000000), 1700000000}, {float32(16), 16}, {json.Number("1700000000"), 1700000000},
		{json.Number("1.7e9"), 1700000000}, {"1700000000", 1700000000}, {named(17), 17},
		{nil, 0}, {0, 0}, {-1, 0}, {"", 0}, {"2026-12-01", 0}, {"-5", 0}, {json.Number("x"), 0}, {true, 0},
		{uint64(math.MaxUint64), 0}, {math.NaN(), 0}, {math.Inf(1), 0}, {math.Inf(-1), 0}, {1e300, 0}, {0.5, 0},
		{time.Unix(17, 0), 0}, {[]int{17}, 0},
	} {
		got, ok := authtime.Seconds(tc.value)
		if got != tc.want || ok != (tc.want != 0) {
			t.Errorf("Seconds(%T %v) = %d, %v, want %d", tc.value, tc.value, got, ok, tc.want)
		}
	}
}

func TestOfPrincipal(t *testing.T) {
	now := time.Unix(1700000000, 0)
	principal := func(values ...any) *claims.ClaimsPrincipal {
		identity := claims.NewClaimsIdentity()
		for _, value := range values {
			identity.AddClaim(claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesAuthenticationTime), claims.WithClaimValue(value)))
		}
		return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity))
	}
	day := now.Add(24 * time.Hour).Unix()
	for name, tc := range map[string]struct {
		principal *claims.ClaimsPrincipal
		want      int64
	}{
		"nobody":           {nil, 0},
		"no identity":      {claims.NewClaimsPrincipal(), 0},
		"no claim":         {principal(), 0},
		"integer":          {principal(1600000000), 1600000000},
		"first of several": {principal(1600000000, 1500000000), 1600000000},
		"a day ahead":      {principal(day), day},
		"more than that":   {principal(day + 1), 0},
		"milliseconds":     {principal(now.UnixMilli()), 0},
		"text":             {principal("yesterday"), 0},
	} {
		got, ok := authtime.Of(tc.principal, now)
		if got != tc.want || ok != (tc.want != 0) {
			t.Errorf("%s: %d, %v, want %d", name, got, ok, tc.want)
		}
	}
}
