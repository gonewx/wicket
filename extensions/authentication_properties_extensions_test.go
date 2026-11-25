// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package extensions

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
)

func TestSetSessionIdAuthenticationPropertiesNilItems(t *testing.T) {
	t.Parallel()

	properties := &auth.Properties{}
	SetSessionIdAuthenticationProperties(properties, "sid")

	require.Equal(t, "sid", GetSessionIdAuthenticationProperties(properties))
	require.Equal(t, "sid", properties.Items["session_id"])
}

func TestSetClientListAuthenticationPropertiesNilItems(t *testing.T) {
	t.Parallel()

	properties := &auth.Properties{}
	SetClientListAuthenticationProperties(properties, []string{"a", "b"})

	clients, err := GetClientListAuthenticationProperties(properties)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, clients)
	require.Equal(t, EncodeList([]string{"a", "b"}), properties.Items["client_list"])
}

func TestAddClientToClientListAuthenticationPropertiesNilItems(t *testing.T) {
	t.Parallel()

	properties := &auth.Properties{}
	require.NoError(t, AddClientToClientListAuthenticationProperties(properties, "a"))

	clients, err := GetClientListAuthenticationProperties(properties)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, clients)
}

func TestAuthenticationPropertiesSettersExistingItems(t *testing.T) {
	t.Parallel()

	items := map[string]string{".redirect": "/x", "session_id": "old", "client_list": EncodeList([]string{"old"})}
	properties := &auth.Properties{Items: items}

	SetSessionIdAuthenticationProperties(properties, "")
	SetClientListAuthenticationProperties(properties, []string{"a"})
	require.NoError(t, AddClientToClientListAuthenticationProperties(properties, "b"))
	// items, not properties.Items: the existing map must be written in place.
	// "WyJhIiwiYiJd" is the stored form of ["a","b"].
	require.Equal(t, map[string]string{".redirect": "/x", "session_id": "", "client_list": "WyJhIiwiYiJd"}, items)

	SetClientListAuthenticationProperties(properties, nil)
	require.Equal(t, map[string]string{".redirect": "/x", "session_id": ""}, items)
}

func TestAuthenticationPropertiesSettersNilOrEmpty(t *testing.T) {
	t.Parallel()

	SetSessionIdAuthenticationProperties(nil, "sid")
	SetClientListAuthenticationProperties(nil, []string{"a"})

	properties := &auth.Properties{}
	SetClientListAuthenticationProperties(properties, nil)
	require.Nil(t, properties.Items)
}
