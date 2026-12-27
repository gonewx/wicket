// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
)

func unsigned(payload string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
}

func TestRestoreIntegers(t *testing.T) {
	t.Parallel()

	// decoded is what encoding/json makes of the payload.
	decoded := func(t *testing.T, payload string) any {
		t.Helper()
		var members map[string]any
		require.NoError(t, json.Unmarshal([]byte(payload), &members))
		return members["value"]
	}
	for name, tc := range map[string]struct {
		payload string
		want    any
	}{
		"beyond 2^53":        {payload: `{"value":9007199254740993}`, want: int64(1<<53 + 1)},
		"negative":           {payload: `{"value":-9007199254740993}`, want: int64(-1<<53 - 1)},
		"unsigned":           {payload: `{"value":18446744073709551615}`, want: uint64(math.MaxUint64)},
		"beyond uint64":      {payload: `{"value":123456789012345678901234567890}`, want: json.Number("123456789012345678901234567890")},
		"2^53":               {payload: `{"value":9007199254740992}`, want: float64(1 << 53)},
		"exponent":           {payload: `{"value":1e+21}`, want: 1e21},
		"small":              {payload: `{"value":5}`, want: float64(5)},
		"nested":             {payload: `{"value":{"ids":[1,9007199254740993],"name":"x"}}`, want: map[string]any{"ids": []any{float64(1), int64(1<<53 + 1)}, "name": "x"}},
		"later member wins":  {payload: `{"value":9007199254740995,"value":9007199254740993}`, want: int64(1<<53 + 1)},
		"string of a number": {payload: `{"value":"9007199254740993"}`, want: "9007199254740993"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			list := []*claims.Claim{nil, claim("sub", "alice"), claim("value", decoded(t, tc.payload))}
			got := RestoreIntegers(list, unsigned(tc.payload))
			require.Len(t, got, 3)
			require.Same(t, list[1], got[1])
			want := *list[2]
			want.Value = tc.want
			require.Equal(t, &want, got[2])
			require.Equal(t, decoded(t, tc.payload), list[2].Value, "the claims passed in are not changed")
		})
	}
}

func TestRestoreIntegersKeepsWhatThePayloadDoesNotConfirm(t *testing.T) {
	t.Parallel()

	rounded := float64(1 << 60)
	for name, tc := range map[string]struct {
		value any
		token string
	}{
		"another number":       {value: rounded, token: unsigned(`{"value":9007199254740993}`)},
		"no such claim":        {value: rounded, token: unsigned(`{"other":1152921504606846977}`)},
		"another kind":         {value: rounded, token: unsigned(`{"value":[1152921504606846977]}`)},
		"another list length":  {value: []any{rounded}, token: unsigned(`{"value":[1152921504606846977,2]}`)},
		"object without a key": {value: map[string]any{"id": rounded}, token: unsigned(`{"value":{"ID":1152921504606846977}}`)},
		"list for an object":   {value: map[string]any{"id": rounded}, token: unsigned(`{"value":[1152921504606846977]}`)},
		"no token":             {value: rounded},
		"no payload":           {value: rounded, token: "a.b"},
		"payload no base64":    {value: rounded, token: "a.*.c"},
		"payload no JSON":      {value: rounded, token: unsigned("{")},
		"payload no object":    {value: rounded, token: unsigned("1152921504606846977")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			list := []*claims.Claim{claim("value", tc.value)}
			require.Equal(t, []*claims.Claim{claim("value", tc.value)}, RestoreIntegers(list, tc.token))
		})
	}
}

// Without a large number the payload is not decoded again.
func TestRestoreIntegersReadsThePayloadOnlyForLargeNumbers(t *testing.T) {
	list := []*claims.Claim{nil, claim("small", float64(1<<53-1)), claim("list", []any{"x", 1.5}), claim("map", map[string]any{"a": true})}
	token := unsigned(`{"small":9007199254740991}`)
	require.Zero(t, testing.AllocsPerRun(100, func() { RestoreIntegers(list, token) }))
}
