// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/google"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/server"
)

func identifyByNumber(ctx *oauthTicket, body []byte) error {
	var user struct {
		Id json.Number `json:"id"`
	}
	if err := json.Unmarshal(body, &user); err != nil {
		return errors.New("the user is not valid JSON")
	}
	if user.Id != "" {
		ctx.Identity().AddClaim(claims.NewClaim(
			claims.WithClaimType(claims.NameIdentifier),
			claims.WithClaimValue(user.Id.String()),
			claims.WithClaimIssuer(ctx.Scheme.Name),
		))
	}
	return nil
}

// TestOAuthLoginWithANumericIdentifier turns the number of a provider into the
// identifier without rounding it.
func TestOAuthLoginWithANumericIdentifier(t *testing.T) {
	t.Parallel()
	p := newLoginProvider(t)
	h := newLoginHost(t, func(r *di.Root) {
		r.ServerConfig().AddOAuthLogin("GitHub", func(o *oauthcore.Options) {
			atProvider(p, o, "id")
			o.SetCallbackPath("/cb")
			e := oauthcore.NewEvents[*oauthcore.Options]()
			e.OnCreatingTicket = func(c *oauthTicket) error { return identifyByNumber(c, []byte(`{"id":9007199254740993}`)) }
			o.SetEvents(e)
		})
	})
	h.serve(t)
	_, f, b := h.login(t, "GitHub", "/cb")
	require.Equal(t, "/done", f.Header.Get("Location"), b)
	require.Equal(t, "9007199254740993", h.tickets.last[wicket.ExternalCookieAuthenticationScheme].FindFirst(claims.NameIdentifier).Value)
}

// TestExternalLoginBehindAPathPrefix serves the login below a path the server
// itself does not see.
func TestExternalLoginBehindAPathPrefix(t *testing.T) {
	t.Parallel()
	p := newLoginProvider(t)
	h := newLoginHost(t, func(r *di.Root) {
		r.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) { atProvider(p, o, "id") })
	})
	h.root.ServerConfig().Freeze()
	srv, err := server.DefaultServer(h.root)
	require.NoError(t, err)
	inner := srv.UseWicket()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr := auth.NewProperties()
		to := "/base/done"
		pr.SetRedirectUri(&to)
		_ = godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context())).Challenge(r, w, "Google", pr)
	}))
	h.server = httptest.NewTLSServer(http.StripPrefix("/base", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := authcore.NewFeature()
		f.SetOriginalPathBase("/base")
		f.SetOriginalPath(r.URL.EscapedPath())
		inner.ServeHTTP(w, r.WithContext(authcore.ContextWithFeature(r.Context(), f)))
	})))
	t.Cleanup(h.server.Close)
	h.browse()
	a, _ := h.get(t, "/base/challenge")
	at, err := a.Location()
	require.NoError(t, err)
	require.Equal(t, h.server.URL+"/base/signin-google", at.Query().Get("redirect_uri"))
	f, b := h.get(t, "/base/signin-google?"+url.Values{"code": {"c"}, "state": {at.Query().Get("state")}}.Encode())
	require.Equal(t, "/base/done", f.Header.Get("Location"), b)
}
