// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package utils

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var hashInputs = []struct {
	name  string
	value string
}{
	{name: "ascii", value: "secret"},
	{name: "multibyte utf-8", value: "密钥-ключ-🔑"},
	{name: "empty as ordinary input", value: ""},
}

func TestSha256(t *testing.T) {
	for _, tc := range hashInputs {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(tc.value))
			expected := base64.StdEncoding.EncodeToString(sum[:])

			got := Sha256(tc.value)

			// 32 字节 -> StdEncoding 带 padding：44 个字符，以单个 '=' 结尾。
			require.Len(t, got, 44)
			require.True(t, strings.HasSuffix(got, "="))
			require.False(t, strings.HasSuffix(got, "=="))

			decoded, err := base64.StdEncoding.DecodeString(got)
			require.NoError(t, err)
			require.Len(t, decoded, sha256.Size)
			require.Equal(t, sum[:], decoded)

			_, err = base64.RawURLEncoding.DecodeString(got)
			require.Error(t, err, "output must be padded StdEncoding, not RawURLEncoding")

			require.Equal(t, expected, got)
		})
	}
}

func TestSha512(t *testing.T) {
	for _, tc := range hashInputs {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha512.Sum512([]byte(tc.value))
			expected := base64.StdEncoding.EncodeToString(sum[:])

			got := Sha512(tc.value)

			// 64 字节 -> StdEncoding 带 padding：88 个字符，以 "==" 结尾。
			require.Len(t, got, 88)
			require.True(t, strings.HasSuffix(got, "=="))

			decoded, err := base64.StdEncoding.DecodeString(got)
			require.NoError(t, err)
			require.Len(t, decoded, sha512.Size)
			require.Equal(t, sum[:], decoded)

			_, err = base64.RawURLEncoding.DecodeString(got)
			require.Error(t, err, "output must be padded StdEncoding, not RawURLEncoding")

			require.Equal(t, expected, got)
		})
	}
}

func TestTimeConstantCompare(t *testing.T) {
	cases := []struct {
		name     string
		left     string
		right    string
		expected bool
	}{
		{name: "equal", left: "abc", right: "abc", expected: true},
		{name: "both empty", left: "", right: "", expected: true},
		{name: "same length different value", left: "abc", right: "abd", expected: false},
		{name: "right longer", left: "abc", right: "abcd", expected: false},
		{name: "left longer", left: "abcd", right: "abc", expected: false},
		{name: "left empty", left: "", right: "abc", expected: false},
		{name: "right empty", left: "abc", right: "", expected: false},
		{name: "different case", left: "abc", right: "ABC", expected: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, TimeConstantCompare(tc.left, tc.right))
		})
	}
}
