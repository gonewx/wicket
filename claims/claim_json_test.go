// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package claims

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClaimKeepsLargeIntegersThroughJSON(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ value, want any }{
		"int64":     {value: int64(1<<53 + 1), want: int64(1<<53 + 1)},
		"negative":  {value: int64(math.MinInt64), want: int64(math.MinInt64)},
		"uint64":    {value: uint64(math.MaxUint64), want: uint64(math.MaxUint64)},
		"number":    {value: json.Number("123456789012345678901234567890"), want: json.Number("123456789012345678901234567890")},
		"2^53":      {value: int64(1 << 53), want: float64(1 << 53)},
		"small int": {value: 5, want: float64(5)},
		"fraction":  {value: 1.5, want: 1.5},
		"exponent":  {value: 1e21, want: 1e21},
		// encoding/json writes a float below 1e21 without an exponent, with the
		// fewest digits that identify it.
		"float as int64":  {value: float64(1 << 60), want: int64(1152921504606847000)},
		"float as number": {value: 1e20, want: json.Number("100000000000000000000")},
		"string":          {value: "9007199254740993", want: "9007199254740993"},
		"bool":            {value: true, want: true},
		"nil":             {},
		"nested": {
			value: map[string]any{"ids": []int64{1, 1<<53 + 1}},
			want:  map[string]any{"ids": []any{float64(1), int64(1<<53 + 1)}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claim := &Claim{Type: "value", Value: tc.value, ValueType: "type", Issuer: "issuer", OriginalIssuer: "original"}
			principal := NewClaimsPrincipal(WithClaimsPrincipalIdentity(NewClaimsIdentity(WithAuthenticationType("pwd"), WithClaims([]*Claim{claim}))))
			raw, err := json.Marshal(principal)
			require.NoError(t, err)
			var read ClaimsPrincipal
			require.NoError(t, json.Unmarshal(raw, &read))
			require.Equal(t, []*Claim{{Type: "value", Value: tc.want, ValueType: "type", Issuer: "issuer", OriginalIssuer: "original"}}, read.Claims())
		})
	}
}

// Apart from large integers a claim is decoded as a struct without a method of
// its own would be.
func TestClaimDecodesLikeAPlainStruct(t *testing.T) {
	t.Parallel()

	type plain Claim
	for _, text := range []string{
		"{}", "null", "[]", "7", `{"Value":null}`, `{"type":"a","VALUE":"b","unknown":{}}`, `{"Type":1}`,
		`{"Value":1e400}`, `{"Type":"a","Value":{"b":[1,2.5,null]},"Issuer":"i"}`, `{"Value":1,"Value":2}`, `{"Value":`,
	} {
		want := plain{Type: "before", Value: "before", Issuer: "before"}
		got := Claim(want)
		wantErr, gotErr := json.Unmarshal([]byte(text), &want), json.Unmarshal([]byte(text), &got)
		if wantErr != nil {
			require.Error(t, gotErr, text)
			continue
		}
		require.NoError(t, gotErr, text)
		require.Equal(t, Claim(want), got, text)
	}
}
