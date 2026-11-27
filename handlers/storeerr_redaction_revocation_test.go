// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"errors"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// TestStoreErrRedactionTokensRevocationHandler drives Process through a
// failing lookup of a refresh token handle containing a ".": the error reads
// the fixed text and reaches the echo store error, and neither the error,
// the response nor the log carries the echo marker or the handle.
func TestStoreErrRedactionTokensRevocationHandler(t *testing.T) {
	t.Parallel()
	const handle = "storeerr.echo.refresh-handle"
	for name, hint := range map[string]string{
		"without hint":            "",
		"with refresh_token hint": wicket.TokenTypeHintsRefreshToken,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refreshTokens := &storeerrecho.RefreshTokenStore{Fail: storeerrecho.Only("GetRefreshToken")}
			out := runRevocationWith(dottedRevocationRequest(handle, hint), revocationSetup{
				clientResult:  authenticatedRevocationClient(),
				validator:     &fakeRevocationRequestValidator{result: dottedRevocationResult(handle, hint)},
				refreshTokens: refreshTokens,
			})
			if !refreshTokens.Called("GetRefreshToken") {
				t.Fatal("the refresh token store was not asked")
			}
			if out.generator.called {
				t.Fatal("a failed lookup reached revocation")
			}
			if out.err == nil || out.err.Error() != dottedRefreshTokenLookupFailureMessage {
				t.Fatalf("Process error = %v, want %q", out.err, dottedRefreshTokenLookupFailureMessage)
			}
			if !errors.Is(out.err, storeerrecho.ErrEcho) {
				t.Fatalf("errors.Is does not reach the echo store error: %v", out.err)
			}
			for what, text := range map[string]string{
				"error":    out.err.Error(),
				"response": out.recorder.Body.String(),
				"log":      out.logs,
			} {
				if leaks := storeerrecho.Leaks(text, handle); len(leaks) > 0 {
					t.Fatalf("%s carries %q:\n%s", what, leaks, text)
				}
			}
			if !strings.Contains(out.logs, "errorType=*storeerrecho.Error") {
				t.Fatalf("the failure was not logged with its type:\n%s", out.logs)
			}
		})
	}
}
