// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	"github.com/gonewx/wicket/claims"
)

func TestClearClaimActionsRemovesTheDefaults(t *testing.T) {
	t.Parallel()

	options := google.NewOptions()
	require.NotEmpty(t, options.ClaimActions())
	options.ClearClaimActions()
	require.Empty(t, options.ClaimActions())

	options.AddClaimAction(oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "sub"))
	identity := claims.NewClaimsIdentity()
	for _, action := range options.ClaimActions() {
		action.Run(`{"id":"111","sub":"222"}`, identity, "Google")
	}
	require.Len(t, identity.FindAll(claims.NameIdentifier), 1)
	require.Equal(t, "222", identity.FindFirst(claims.NameIdentifier).Value)
}
