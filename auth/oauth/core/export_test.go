// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"testing"

	"github.com/gonewx/wicket/auth"
)

// SetStoreTokensForTest replaces the token storage function used by
// HandleRemoteAuthenticate and restores it when the test ends. Tests that
// call it must not run in parallel with other tests of this package that
// drive the callback with SaveTokens set.
func SetStoreTokensForTest(t testing.TB, f func(*auth.Properties, []*auth.Token) error) {
	t.Helper()
	previous := storeTokens
	storeTokens = f
	t.Cleanup(func() { storeTokens = previous })
}
