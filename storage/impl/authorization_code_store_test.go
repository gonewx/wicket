// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/storage/models"
)

func TestAuthorizationCodeStoreDoesNotShareProperties(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewAuthorizationCodeStore()
	code := models.NewAuthorizationCode()
	code.Properties["tier"] = "basic"
	require.NoError(t, store.StoreAuthorizationCode(ctx, "handle", code))
	code.Properties["tier"] = "changed after the write"

	read, err := store.GetAuthorizationCode(ctx, "handle")
	require.NoError(t, err)
	require.Equal(t, map[string]string{"tier": "basic"}, read.Properties)
	read.Properties["tier"] = "changed after the read"

	taken, err := store.TakeAuthorizationCode(ctx, "handle")
	require.NoError(t, err)
	require.Equal(t, map[string]string{"tier": "basic"}, taken.Properties)
}
