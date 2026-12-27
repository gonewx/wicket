// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package exactjson

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeKeepsIntegers(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]any{
		"0":                    float64(0),
		"-0":                   math.Copysign(0, -1),
		"42":                   float64(42),
		"9007199254740992":     float64(1 << 53),
		"-9007199254740992":    float64(-1 << 53),
		"9007199254740993":     int64(1<<53 + 1),
		"-9007199254740993":    int64(-1<<53 - 1),
		"9223372036854775807":  int64(math.MaxInt64),
		"-9223372036854775808": int64(math.MinInt64),
		"9223372036854775808":  uint64(math.MaxInt64) + 1,
		"18446744073709551615": uint64(math.MaxUint64),
		"18446744073709551616": json.Number("18446744073709551616"),
		"-9223372036854775809": json.Number("-9223372036854775809"),
		"1.5":                  1.5,
		"9007199254740993.0":   float64(1 << 53),
		"1e3":                  float64(1000),
		"1E+21":                1e21,
		`"9007199254740993"`:   "9007199254740993",
		"null":                 nil,
		"true":                 true,
		"[]":                   []any{},
		`{"id":[9007199254740993,1],"in":{"id":18446744073709551615,"none":null}}`: map[string]any{
			"id": []any{int64(1<<53 + 1), float64(1)},
			"in": map[string]any{"id": uint64(math.MaxUint64), "none": nil},
		},
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()
			got, err := Decode([]byte(text))
			require.NoError(t, err)
			require.Equal(t, want, got)
			if want == float64(0) {
				require.Equal(t, math.Signbit(want.(float64)), math.Signbit(got.(float64)))
			}
		})
	}
}

// Everything but large integers decodes as encoding/json decodes it, errors
// included.
func TestDecodeFollowsEncodingJSON(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"", "{", "01", "1 2", "{} x", "1e400", "[1e400]", `{"a":-1e400}`, "nul", `{"a":1,"a":2}`, " 7 "} {
		var want any
		wantErr := json.Unmarshal([]byte(text), &want)
		got, err := Decode([]byte(text))
		if wantErr != nil {
			require.Error(t, err, text)
			continue
		}
		require.NoError(t, err, text)
		require.Equal(t, want, got, text)
	}
}

func TestSame(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		a, b any
		want bool
	}{
		"number types":        {a: int64(5), b: float64(5), want: true},
		"neighbours":          {a: int64(1<<53 + 1), b: float64(1 << 53)},
		"lists of two types":  {a: []string{"a"}, b: []any{"a"}, want: true},
		"list order":          {a: []string{"a", "b"}, b: []string{"b", "a"}},
		"objects":             {a: map[string]any{"a": 1, "b": 2}, b: map[string]int{"b": 2, "a": 1}, want: true},
		"object and its text": {a: map[string]any{"a": 1}, b: `{"a":1}`},
		"number and its text": {a: 5, b: "5"},
		"no JSON":             {a: func() {}, b: func() {}},
	} {
		require.Equal(t, tc.want, Same(tc.a, tc.b), name)
	}
}
