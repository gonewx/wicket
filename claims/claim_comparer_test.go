// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package claims

import "testing"

func TestClaimComparerComparesUncomparableValues(t *testing.T) {
	t.Parallel()

	address := func(city string) map[string]any { return map[string]any{"city": city} }
	for name, tc := range map[string]struct {
		a, b any
		want bool
	}{
		"equal maps":         {a: address("x"), b: address("x"), want: true},
		"different maps":     {a: address("x"), b: address("y")},
		"equal slices":       {a: []string{"a"}, b: []string{"a"}, want: true},
		"slice and string":   {a: []string{"a"}, b: "a"},
		"array holding maps": {a: [1]any{address("x")}, b: [1]any{address("x")}, want: true},
		"equal strings":      {a: "a", b: "a", want: true},
		"nil values":         {want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claim := func(value any) *Claim { return NewClaim(WithClaimType("t"), WithClaimValue(value)) }
			if got := NewClaimComparer().Equal(claim(tc.a), claim(tc.b)); got != tc.want {
				t.Fatalf("Equal = %v, want %v", got, tc.want)
			}
		})
	}
}
