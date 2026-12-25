// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
)

func TestCheckSessionStateWarnings(t *testing.T) {
	t.Parallel()

	const (
		fallback = "check session state cookie is written with SameSite=Lax"
		rejected = "browsers reject the session cookie"
		badName  = "check session page is not available"
	)
	notSecure := func(o *config_options.WicketOptions) { o.ServerSideSessions.CookieSecure = false }
	for name, tc := range map[string]struct {
		configure func(*config_options.WicketOptions)
		want      []string
	}{
		"defaults": {func(*config_options.WicketOptions) {}, nil},
		"not secure, session cookie lax": {func(o *config_options.WicketOptions) {
			notSecure(o)
			o.ServerSideSessions.CookieSameSite = http.SameSiteLaxMode
		}, []string{fallback}},
		"not secure, both none": {notSecure, []string{rejected}},
		"not secure, both lax": {func(o *config_options.WicketOptions) {
			notSecure(o)
			o.ServerSideSessions.CookieSameSite = http.SameSiteLaxMode
			o.Authentication.CheckSessionCookieSameSiteMode = http.SameSiteLaxMode
		}, nil},
		"lax": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = http.SameSiteLaxMode
		}, nil},
		"strict": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = http.SameSiteStrictMode
		}, nil},
		"name not valid": {func(o *config_options.WicketOptions) { o.Authentication.CheckSessionCookieName = "op state" }, []string{badName}},
		"disabled": {func(o *config_options.WicketOptions) {
			notSecure(o)
			o.ServerSideSessions.DisableCheckSessionState = true
		}, nil},
		"endpoint off": {func(o *config_options.WicketOptions) {
			notSecure(o)
			o.Endpoints.EnableCheckSessionEndpoint = false
		}, nil},
		"sessions off": {func(o *config_options.WicketOptions) {
			notSecure(o)
			o.ServerSideSessions.Enabled = false
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := NewRoot()
			require.NoError(t, err)
			options := godi.GetRequired[*config_options.WicketOptions](root)
			options.ServerSideSessions.Enabled = true
			options.UserInteraction.LoginUrl = "/login"
			tc.configure(options)
			logger, out := bufferLogger(slog.LevelWarn)
			cfg := root.ServerConfig()
			cfg.SetLogger(logger)
			cfg.AllowInMemoryFallback()
			cfg.Freeze()

			var got []string
			for _, line := range strings.Split(out.String(), "\n") {
				for _, warning := range []string{fallback, rejected, badName} {
					if strings.Contains(line, warning) {
						got = append(got, warning)
					}
				}
			}
			require.Equal(t, tc.want, got, out.String())
		})
	}
}
