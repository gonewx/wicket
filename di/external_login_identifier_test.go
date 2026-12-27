// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
)

// TestClearedClaimActionsLeaveTheIdentifierToTheHost signs users in after the
// default claim actions are cleared. Only the claim actions of the host tell
// who the user is; when they do not, nobody is signed in.
func TestClearedClaimActionsLeaveTheIdentifierToTheHost(t *testing.T) {
	t.Parallel()

	subject := oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "sub")
	tests := map[string]struct {
		user   string
		action oauth.ClaimAction
		want   string
	}{
		"both fields":          {user: `{"id":"111","sub":"222"}`, action: subject, want: "222"},
		"same value":           {user: `{"id":"111","sub":"111"}`, action: subject, want: "111"},
		"only the own field":   {user: `{"sub":"222"}`, action: subject, want: "222"},
		"default field mapped": {user: `{"id":"111","sub":"222"}`, action: oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id"), want: "111"},
		"field is missing":     {user: `{"id":"111"}`, action: subject},
		"field is null":        {user: `{"id":"111","sub":null}`, action: subject},
		"field is a number":    {user: `{"id":"111","sub":222}`, action: subject},
		"field is a boolean":   {user: `{"id":"111","sub":true}`, action: subject},
		"field is blank":       {user: `{"id":"111","sub":" "}`, action: subject},
		"no own identifier":    {user: `{"id":"111","sub":"222"}`},
		"only the sub claim":   {user: `{"id":"111","sub":"222"}`, action: oauth.NewJsonKeyClaimAction(wicket.JwtClaimTypesSubject, "sub")},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := newLoginProvider(t)
			users := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, test.user)
			}))
			t.Cleanup(users.Close)
			h := newLoginHost(t, func(root *di.Root) {
				root.ServerConfig().AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) {
					atProvider(provider, o, "google-one")
					o.SetUserInformationEndpoint(users.URL)
					o.ClearClaimActions()
					if test.action != nil {
						o.AddClaimAction(test.action)
					}
				})
			})
			h.serve(t)

			_, finished, body := h.login(t, wicket.GoogleAuthenticationScheme, "/signin-google")
			if test.want == "" {
				require.Equal(t, http.StatusInternalServerError, finished.StatusCode)
				require.Empty(t, h.tickets.last, "nobody is signed in")
				return
			}
			require.Equal(t, "/done", finished.Header.Get("Location"), body)
			principal := h.tickets.last[wicket.ExternalCookieAuthenticationScheme]
			require.NotNil(t, principal)
			require.Len(t, principal.FindAll(claims.NameIdentifier), 1)
			require.Equal(t, test.want, principal.FindFirst(claims.NameIdentifier).Value)
		})
	}
}
