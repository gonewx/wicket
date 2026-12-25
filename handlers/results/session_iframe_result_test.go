// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
)

func newSessionIframeOptions() *config_options.WicketOptions {
	options := config_options.NewWicketOptions()
	options.ServerSideSessions.Enabled = true
	return options
}

func TestCheckSessionPageAllowsItsOwnScript(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*config_options.WicketOptions){
		"defaults":           func(*config_options.WicketOptions) {},
		"special characters": func(o *config_options.WicketOptions) { o.Authentication.CheckSessionCookieName = "op!#$%&'*+-.^_`|~" },
		"disabled":           func(o *config_options.WicketOptions) { o.ServerSideSessions.DisableCheckSessionState = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := newSessionIframeOptions()
			configure(options)
			recorder := httptest.NewRecorder()
			require.NoError(t, NewSessionIframeResult(options).Execute(recorder, httptest.NewRequest(http.MethodGet, "https://server", nil)))
			require.Equal(t, http.StatusOK, recorder.Code)
			requireInlineHashInCsp(t, recorder, "script", "script-src")
			policy := parseCsp(recorder.Header().Get("Content-Security-Policy"))
			require.Equal(t, []string{"'none'"}, policy["default-src"])
			require.NotContains(t, policy, "frame-ancestors")
			require.Empty(t, recorder.Header().Get("X-Frame-Options"), "relying parties embed the page")

			body := recorder.Body.String()
			require.Equal(t, 2, strings.Count(body, "<script"))
			require.Equal(t, 2, strings.Count(body, "</script>"))
			_, rest, found := strings.Cut(body, "type=\"application/json\">")
			require.True(t, found)
			raw, _, _ := strings.Cut(rest, "</script>")
			require.NotContains(t, raw, "&")
			var config map[string]any
			require.NoError(t, json.Unmarshal([]byte(raw), &config))
			require.EqualValues(t, 178, config["maxMessageLength"])
			switch name {
			case "defaults":
				require.Equal(t, "wicket.session.state", config["cookieName"])
			case "special characters":
				require.Equal(t, options.Authentication.CheckSessionCookieName, config["cookieName"])
			case "disabled":
				require.Empty(t, config["cookieName"])
				require.NotContains(t, body, "wicket.session")
			}
		})
	}
}
