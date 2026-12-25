// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package sessionstate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
)

// sessionOptions are the default options with server-side sessions on.
func sessionOptions(configure func(*config_options.WicketOptions)) *config_options.WicketOptions {
	options := config_options.NewWicketOptions()
	options.ServerSideSessions.Enabled = true
	if configure != nil {
		configure(options)
	}
	return options
}

func TestStateCookieRules(t *testing.T) {
	t.Parallel()

	const lax, none, strict = http.SameSiteLaxMode, http.SameSiteNoneMode, http.SameSiteStrictMode
	for name, tc := range map[string]struct {
		configure func(*config_options.WicketOptions)
		// name is "" while no state cookie may be written.
		name       string
		sameSite   http.SameSite
		secure     bool
		attributes string
	}{
		"defaults": {nil, "wicket.session.state", none, true, "; Path=/; Secure; SameSite=None"},
		"not secure": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.CookieSecure = false
		}, "wicket.session.state", lax, false, "; Path=/; SameSite=Lax"},
		"not secure, session cookie lax": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.CookieSecure = false
			o.ServerSideSessions.CookieSameSite = lax
		}, "wicket.session.state", lax, false, "; Path=/; SameSite=Lax"},
		"lax": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = lax
		}, "wicket.session.state", lax, true, "; Path=/; Secure; SameSite=Lax"},
		"strict": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = strict
		}, "wicket.session.state", strict, true, "; Path=/; Secure; SameSite=Strict"},
		"strict, not secure": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = strict
			o.ServerSideSessions.CookieSecure = false
		}, "wicket.session.state", strict, false, "; Path=/; SameSite=Strict"},
		"zero SameSite": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = 0
		}, "wicket.session.state", none, true, "; Path=/; Secure; SameSite=None"},
		"default SameSite": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = http.SameSiteDefaultMode
		}, "wicket.session.state", none, true, "; Path=/; Secure; SameSite=None"},
		"default SameSite, not secure": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieSameSiteMode = http.SameSiteDefaultMode
			o.ServerSideSessions.CookieSecure = false
		}, "wicket.session.state", lax, false, "; Path=/; SameSite=Lax"},
		"own name": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieName = "op.state"
		}, "op.state", none, true, "; Path=/; Secure; SameSite=None"},
		"both names changed alike": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieName = "op"
			o.ServerSideSessions.CookieName = "op"
		}, "op.state", none, true, "; Path=/; Secure; SameSite=None"},
		"session cookie renamed": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.CookieName = "op"
		}, "wicket.session", none, true, "; Path=/; Secure; SameSite=None"},
		"session cookie name empty": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.CookieName = ""
		}, "wicket.session.state", none, true, "; Path=/; Secure; SameSite=None"},
		"domain set": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieDomain = "example.com"
		}, "wicket.session.state", none, true, "; Path=/; Secure; SameSite=None"},
		"name not valid": {func(o *config_options.WicketOptions) {
			o.Authentication.CheckSessionCookieName = "op state"
		}, "", 0, false, ""},
		"disabled": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.DisableCheckSessionState = true
		}, "", 0, false, ""},
		"endpoint off": {func(o *config_options.WicketOptions) {
			o.Endpoints.EnableCheckSessionEndpoint = false
		}, "", 0, false, ""},
		"sessions off": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions.Enabled = false
		}, "", 0, false, ""},
		"no session options": {func(o *config_options.WicketOptions) {
			o.ServerSideSessions = nil
		}, "", 0, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := sessionOptions(tc.configure)
			cookie := NewCookie(options)
			recorder := httptest.NewRecorder()
			cookie.Write(recorder, httptest.NewRequest(http.MethodGet, "/", nil), "session-1", time.Hour)
			written := recorder.Result().Cookies()
			config := NewPageConfig(options)
			require.Equal(t, tc.name != "", cookie.Usable())
			require.Equal(t, tc.name, config.CookieName)
			require.Equal(t, tc.attributes, config.CookieAttributes)
			require.Equal(t, 178, config.MaxMessageLength)
			if tc.name == "" {
				require.Empty(t, written)
				return
			}
			require.Len(t, written, 1)
			got := written[0]
			require.Equal(t, tc.name, got.Name)
			require.Equal(t, BrowserState("session-1"), got.Value)
			require.NotEmpty(t, got.Value)
			require.Equal(t, tc.sameSite, got.SameSite)
			require.Equal(t, tc.secure, got.Secure)
			require.Equal(t, 3600, got.MaxAge)
			require.Equal(t, "/", got.Path)
			require.Empty(t, got.Domain)
			require.False(t, got.HttpOnly, "the page script reads the cookie")
			require.NotContains(t, strings.ToLower(recorder.Header().Get("Set-Cookie")), "domain")

			// Removing it takes the same name, path and attributes.
			recorder = httptest.NewRecorder()
			cookie.Clear(recorder)
			cleared := recorder.Result().Cookies()
			require.Len(t, cleared, 1)
			require.Negative(t, cleared[0].MaxAge)
			require.Empty(t, cleared[0].Value)
			require.Equal(t, []any{tc.name, "/", "", tc.secure, tc.sameSite},
				[]any{cleared[0].Name, cleared[0].Path, cleared[0].Domain, cleared[0].Secure, cleared[0].SameSite})
		})
	}
}

func TestPageConfigFollowsTheClientIdLimit(t *testing.T) {
	t.Parallel()

	options := sessionOptions(func(o *config_options.WicketOptions) { o.InputLengthRestrictions.ClientId = 300 })
	require.Equal(t, 378, NewPageConfig(options).MaxMessageLength)
}

func TestStateCookieLifetime(t *testing.T) {
	t.Parallel()

	for lifetime, want := range map[time.Duration]int{
		time.Hour:               3600,
		1500 * time.Millisecond: 1,
		300 * time.Millisecond:  1,
		0:                       1,
	} {
		t.Run(lifetime.String(), func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			NewCookie(sessionOptions(nil)).Sync(recorder, httptest.NewRequest(http.MethodGet, "/", nil), "session-1", lifetime)
			require.Len(t, recorder.Result().Cookies(), 1)
			require.Equal(t, want, recorder.Result().Cookies()[0].MaxAge)
		})
	}
}
