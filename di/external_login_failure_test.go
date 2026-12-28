// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"log/slog"
	"net/url"
	"slices"
	"testing"

	"github.com/gonewx/wicket/auth/oauth"
	"github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
)

// When a login fails, the log says why. The browser gets the same answer every
// time and nothing the provider has sent.
func TestFailedExternalLoginSaysWhyInTheLogOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		answer url.Values
		// state is sent instead of the one the login was started with.
		state string
		// newBrowser is whether another browser comes back.
		newBrowser bool
		want       string
	}{
		"no state":               {answer: url.Values{"code": {"provider-code"}}, state: "unknown", want: "The oauth state was missing or invalid."},
		"another browser":        {answer: url.Values{"code": {"provider-code"}}, newBrowser: true, want: "The oauth state was missing or invalid."},
		"denied":                 {answer: url.Values{"error": {"access_denied"}, "error_description": {"provider detail"}, "error_uri": {"https://provider.example/why"}}, want: "Access was denied by the resource owner or by the remote server. access_denied, provider detail, https://provider.example/why"},
		"an error":               {answer: url.Values{"error": {"server_error"}}, want: "server_error"},
		"an error with a reason": {answer: url.Values{"error": {"server_error"}, "error_description": {"provider detail"}, "error_uri": {"https://provider.example/why"}}, want: "server_error;Description=provider detail;Uri=https://provider.example/why"},
		"no code":                {answer: url.Values{}, want: "Code was not found."},
	} {
		for _, page := range []string{"", "/login-failed"} {
			t.Run(name+page, func(t *testing.T) {
				provider := newLoginProvider(t)
				log := &recordedLog{}
				h := newLoginHost(t, func(root *di.Root) {
					root.ServerConfig().SetLogger(slog.New(log))
					root.ServerConfig().SetExternalFailurePath(page)
					root.ServerConfig().AddOAuthLogin("Provider", func(o *core.Options) {
						atProvider(provider, o, "id")
						o.SetCallbackPath("/signin-provider")
						o.AddClaimAction(oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id"))
						events := core.NewEvents[*core.Options]()
						events.OnCreatingTicket = createUser
						o.SetEvents(events)
					})
				})
				h.serve(t)
				started, _ := h.get(t, "/challenge?scheme=Provider")
				at, err := started.Location()
				if err != nil {
					t.Fatal(err)
				}
				answer := url.Values{"state": {at.Query().Get("state")}}
				if tc.state != "" {
					answer.Set("state", tc.state)
				}
				for key, value := range tc.answer {
					answer[key] = value
				}
				if tc.newBrowser {
					h.browse()
				}
				log.take()
				finished, body := h.get(t, "/signin-provider?"+answer.Encode())

				// Pages of the host compare the code, so it is written out here.
				if page == "" && (finished.StatusCode != 500 || body != "External login failed.\n") ||
					page != "" && (finished.StatusCode != 302 || finished.Header.Get("Location") != page+"?error=external_login_failed") {
					t.Errorf("%d %v %q", finished.StatusCode, finished.Header, body)
				}
				var reasons []string
				for _, record := range log.take() {
					if record.level == slog.LevelWarn && record.message == "request-handler processing failed" && record.attrs["scheme"].String() == "Provider" {
						reasons = append(reasons, record.attrs["error"].String())
					}
				}
				if want := "An error was encountered while handling the remote login. " + tc.want; !slices.Equal(reasons, []string{want}) {
					t.Errorf("the log says %q, want %q", reasons, want)
				}
			})
		}
	}
}
