// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package google_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/stretchr/testify/require"
)

// TestGoogleUserInformationRedirectFails checks that a redirect of the user
// information endpoint yields no ticket, whatever the second server answers.
func TestGoogleUserInformationRedirectFails(t *testing.T) {
	t.Parallel()

	var followed atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = w.Write([]byte(`{"id":"somebody-else"}`))
	}))
	defer second.Close()
	first := httptest.NewServer(http.RedirectHandler(second.URL, http.StatusTemporaryRedirect))
	defer first.Close()

	h := newTestHandler(newTestOptions(func(o *google.Options) {
		// Closing a server closes connections of the default transport.
		o.SetBackchannelHttpHandler(&http.Transport{})
		o.SetUserInformationEndpoint(first.URL)
	}))
	initHandler(t, h)
	ticket, err := h.CreateTicket(claimspkg.NewClaimsIdentity(), auth.NewProperties(), &oauth.TokenResponse{AccessToken: "google-access-token"})

	require.EqualError(t, err, "google: retrieving user information failed with status 307")
	require.Nil(t, ticket)
	require.Zero(t, followed.Load(), "requests to the second server")
}
