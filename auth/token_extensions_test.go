// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package auth

import (
	"testing"

	"github.com/gonewx/wicket"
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

// TestGetTokens covers the stored-token lookup of Properties.GetTokens (DW-579).
func TestGetTokens(t *testing.T) {
	t.Parallel()

	t.Run("round trip", func(t *testing.T) {
		t.Parallel()

		// Names are stored out of alphabetical order so that the order of
		// .TokenNames is what is asserted.
		properties := NewProperties()
		require.NoError(t, StoreTokens(properties, []*Token{
			{Name: "b", Value: "token-b"},
			{Name: "a", Value: "token-a"},
		}))
		require.Equal(t, []*Token{
			{Name: "b", Value: "token-b"},
			{Name: "a", Value: "token-a"},
		}, properties.GetTokens())
		require.Equal(t, map[string]string{
			TokenKeyPrefix + "a": "token-a",
			TokenKeyPrefix + "b": "token-b",
			TokenNamesKey:        "b;a",
		}, properties.Items, "GetTokens must not modify Items")
	})

	tests := []struct {
		name       string
		properties *Properties
		want       []*Token
	}{
		{
			name: "empty value kept",
			properties: &Properties{Items: map[string]string{
				TokenNamesKey:        "a;b",
				TokenKeyPrefix + "a": "token-a",
				TokenKeyPrefix + "b": "",
			}},
			want: []*Token{{Name: "a", Value: "token-a"}, {Name: "b", Value: ""}},
		},
		{
			name: "missing token key skipped",
			properties: &Properties{Items: map[string]string{
				TokenNamesKey:        "a;b",
				TokenKeyPrefix + "a": "token-a",
			}},
			want: []*Token{{Name: "a", Value: "token-a"}},
		},
		{
			name: "all token keys missing",
			properties: &Properties{Items: map[string]string{
				TokenNamesKey: "a;b",
				"other":       "kept",
			}},
		},
		{name: "nil receiver"},
		{name: "nil items", properties: &Properties{}},
		{
			name: "no token names",
			properties: &Properties{Items: map[string]string{
				TokenKeyPrefix + "a": "token-a",
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, tt.properties.GetTokens())
		})
	}
}

// TestStoreTokensRemovesOldTokens stores tokens again over earlier ones
// (DW-579).
func TestStoreTokensRemovesOldTokens(t *testing.T) {
	t.Parallel()

	t.Run("different names", func(t *testing.T) {
		t.Parallel()

		properties := &Properties{Items: map[string]string{"other": "kept"}}
		require.NoError(t, StoreTokens(properties, []*Token{
			{Name: "a", Value: "token-a"},
			{Name: "b", Value: "token-b"},
		}))
		require.NoError(t, StoreTokens(properties, []*Token{{Name: "c", Value: "token-c"}}))

		require.Equal(t, map[string]string{
			"other":              "kept",
			TokenKeyPrefix + "c": "token-c",
			TokenNamesKey:        "c",
		}, properties.Items)

		value, err := GetTokenValue(properties, "a")
		require.NoError(t, err)
		require.Empty(t, value)
	})

	t.Run("empty list", func(t *testing.T) {
		t.Parallel()

		properties := &Properties{Items: map[string]string{"other": "kept"}}
		require.NoError(t, StoreTokens(properties, []*Token{{Name: "a", Value: "token-a"}}))
		require.NoError(t, StoreTokens(properties, []*Token{}))

		require.Equal(t, map[string]string{"other": "kept"}, properties.Items)
	})
}

// TestStoreTokensInvalidTokensKeepOldTokens stores invalid token lists over
// earlier tokens, which must be left as they were (DW-581).
func TestStoreTokensInvalidTokensKeepOldTokens(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		tokens []*Token
		msg    string
	}{
		{name: "empty name", tokens: []*Token{{Value: "token-x"}}, msg: "Token name cannot be null: "},
		{name: "nil token", tokens: []*Token{nil}, msg: "Token cannot be null: "},
		{name: "empty name after valid", tokens: []*Token{{Name: "c", Value: "token-c"}, {Value: "token-x"}}, msg: "Token name cannot be null: "},
		{name: "nil token after valid", tokens: []*Token{{Name: "c", Value: "token-c"}, nil}, msg: "Token cannot be null: "},
		{name: "empty name after stored name", tokens: []*Token{{Name: "a", Value: "new"}, {}}, msg: "Token name cannot be null: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			properties := &Properties{Items: map[string]string{"other": "kept"}}
			require.NoError(t, StoreTokens(properties, []*Token{
				{Name: "a", Value: "token-a"},
				{Name: "b", Value: "token-b"},
			}))

			err := StoreTokens(properties, tt.tokens)
			require.ErrorIs(t, err, wicket.ArgumentNullException)
			require.EqualError(t, err, tt.msg+wicket.ArgumentNullException.Error())
			require.Equal(t, map[string]string{
				"other":              "kept",
				TokenKeyPrefix + "a": "token-a",
				TokenKeyPrefix + "b": "token-b",
				TokenNamesKey:        "a;b",
			}, properties.Items)
		})
	}
}
