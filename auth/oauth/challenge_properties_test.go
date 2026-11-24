// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oauth_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
)

func TestChallengePropertiesScope(t *testing.T) {
	t.Parallel()

	t.Run("returns scopes when set", func(t *testing.T) {
		t.Parallel()
		cp := oauth.NewChallengeProperties()
		cp.SetScope([]string{"a", "b"})
		assert.Equal(t, []string{"a", "b"}, cp.Scope())
	})

	t.Run("returns nil when unset", func(t *testing.T) {
		t.Parallel()
		cp := oauth.NewChallengeProperties()
		assert.NotPanics(t, func() { assert.Nil(t, cp.Scope()) })
	})

	t.Run("returns nil when unset via google embedding", func(t *testing.T) {
		t.Parallel()
		cp := google.NewChallengeProperties()
		assert.NotPanics(t, func() { assert.Nil(t, cp.Scope()) })
	})

	t.Run("returns nil when value has wrong type", func(t *testing.T) {
		t.Parallel()
		cp := oauth.NewChallengeProperties()
		cp.SetParameter(oauth.ScopeKey, "openid email")
		assert.NotPanics(t, func() { assert.Nil(t, cp.Scope()) })
	})
}
