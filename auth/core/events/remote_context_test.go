// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package events_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/core/events"
	"github.com/stretchr/testify/require"
)

// TestRemoteContextFail locks the Result produced by Fail: a nil error is
// still a rejection and must not leave Failure nil (DW-535).
func TestRemoteContextFail(t *testing.T) {
	t.Parallel()

	fail := func(err error) *auth.HandleRequestResult {
		ctx := events.NewRemoteContext(
			httptest.NewRequest(http.MethodGet, "/signin-ext", nil), httptest.NewRecorder(),
			auth.NewScheme("ext", "handler"), core.NewRemoteOptions(), nil)
		ctx.Fail(err)
		return ctx.Result
	}

	t.Run("nil error", func(t *testing.T) {
		t.Parallel()
		result := fail(nil)
		require.NotNil(t, result)
		require.ErrorIs(t, result.Failure, events.ErrFailWithoutError)
		require.ErrorIs(t, result.Failure, wicket.InvalidOperationException)
		require.False(t, result.Handled)
		require.False(t, result.Skipped)
	})

	t.Run("non-nil error", func(t *testing.T) {
		t.Parallel()
		errHost := errors.New("host rejected the login")
		result := fail(errHost)
		require.NotNil(t, result)
		require.Same(t, errHost, result.Failure)
		require.NotErrorIs(t, result.Failure, events.ErrFailWithoutError)
		require.False(t, result.Handled)
		require.False(t, result.Skipped)
	})
}
