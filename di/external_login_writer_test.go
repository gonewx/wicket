// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/server"
)

// markingWriter adds a header when the response starts, as a middleware that
// saves a session or compresses the body does.
type markingWriter struct{ http.ResponseWriter }

func (w markingWriter) WriteHeader(status int) {
	w.Header().Set("X-Saved", "yes")
	w.ResponseWriter.WriteHeader(status)
}

// TestChallengeWritesToTheWriterOfTheHost starts a login behind a middleware of
// the host that asks who the user is, then wraps the writer and strips a
// prefix. The login returns to the path the browser asked for.
func TestChallengeWritesToTheWriterOfTheHost(t *testing.T) {
	t.Parallel()

	provider := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		root.ServerConfig().AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) { atProvider(provider, o, "google-one") })
	})
	h.root.ServerConfig().Freeze()
	srv, err := server.DefaultServer(h.root)
	require.NoError(t, err)
	service := func(r *http.Request) auth.Service {
		return godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context()))
	}
	page := http.StripPrefix("/app", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := service(r).Challenge(r, w, wicket.GoogleAuthenticationScheme, nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	host := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := service(r).Authenticate(r, w, wicket.GoogleAuthenticationScheme); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		page.ServeHTTP(markingWriter{w}, r)
	})
	h.server = httptest.NewTLSServer(srv.UseWicket()(host))
	t.Cleanup(h.server.Close)
	h.browse()

	started, _ := h.get(t, "/app/page")
	require.Equal(t, http.StatusFound, started.StatusCode)
	require.Len(t, started.Cookies(), 1)
	at, err := started.Location()
	require.NoError(t, err)
	finished, _ := h.get(t, "/signin-google?"+url.Values{"code": {"provider-code"}, "state": {at.Query().Get("state")}}.Encode())
	require.Equal(t, "/app/page", finished.Header.Get("Location"))
	require.Equal(t, "yes", started.Header.Get("X-Saved"))
}
