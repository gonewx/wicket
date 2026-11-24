// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreatingTicketContextExpiresIn covers DW-538 with explicit lifetimes.
// body is the token response; see TestOAuthCallbackExpiresIn for the agreement
// with the saved expires_at.
func TestCreatingTicketContextExpiresIn(t *testing.T) {
	t.Parallel()

	lifetime := func(d time.Duration) *time.Duration { return &d }

	tests := []struct {
		name string
		body string
		want *time.Duration
	}{
		{name: "integer", body: `{"expires_in":3600}`, want: lifetime(time.Hour)},
		{name: "padded", body: `{"expires_in":" 3600 "}`, want: lifetime(time.Hour)},
		{name: "integral fraction", body: `{"expires_in":"3600.0"}`, want: lifetime(time.Hour)},
		{name: "zero", body: `{"expires_in":0}`, want: lifetime(0)},
		{name: "max", body: `{"expires_in":9223372036}`, want: lifetime(9223372036 * time.Second)},

		{name: "negative", body: `{"expires_in":-1}`},
		{name: "above max", body: `{"expires_in":9223372037}`},
		{name: "above int64", body: `{"expires_in":99999999999999999999}`},
		{name: "above int64 string", body: `{"expires_in":"99999999999999999999"}`},
		{name: "text", body: `{"expires_in":"abc"}`},
		{name: "missing", body: `{}`},
		{name: "empty", body: `{"expires_in":""}`},
		{name: "blank", body: `{"expires_in":"  "}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, err := oauthcore.NewCreatingTicketContext(
				nil,
				auth.NewProperties(),
				httptest.NewRequest(http.MethodGet, "http://example.com/signin-oauth", nil),
				httptest.NewRecorder(),
				&auth.Scheme{Name: "oauth", HandlerType: "OAuthHandler"},
				oauthcore.NewOptions(),
				&http.Client{},
				oauth.NewTokenResponse(tc.body),
				"{}",
			)
			require.NoError(t, err)

			assert.Equal(t, tc.want, ctx.ExpiresIn())
		})
	}
}
