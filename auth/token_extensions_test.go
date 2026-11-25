// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package auth

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStoreTokensNilItems stores tokens, one with an empty value, into
// properties whose Items is nil (DW-576).
func TestStoreTokensNilItems(t *testing.T) {
	t.Parallel()

	properties := &Properties{}
	require.NoError(t, StoreTokens(properties, []*Token{
		{Name: "a", Value: "token-a"},
		{Name: "b", Value: ""},
	}))

	require.Equal(t, map[string]string{
		TokenKeyPrefix + "a": "token-a",
		TokenKeyPrefix + "b": "",
		TokenNamesKey:        "a;b",
	}, properties.Items)
}
