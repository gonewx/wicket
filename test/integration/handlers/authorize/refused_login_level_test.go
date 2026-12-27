// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"log/slog"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/internal/loginreceipt"
)

// Anybody can open an address that says the login page was visited. That a
// user who is logged in is refused points at the login page.
func TestRefusedLoginLogLevel(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		a := require.New(t)
		for _, session := range []bool{false, true} {
			returnUrl := s.changed(s.startAtLogin(loginParameters("prompt", "login")).returnUrl,
				func(values url.Values) { values.Del(loginreceipt.Parameter) })
			want, other := slog.LevelInfo, slog.LevelWarn
			if session {
				s.authenticate("alice")
				want, other = other, want
			}
			s.logs.reset()
			s.requireLoginRequired(s.open(returnUrl))
			a.Len(s.logs.find(want, "required login"), 1, "session %v", session)
			a.Empty(s.logs.find(other, "required login"), "session %v", session)
		}
	})
}
