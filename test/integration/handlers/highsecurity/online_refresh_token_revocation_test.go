// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestHighSecurityProfileRevokesOnlineRefreshTokensAtLogout signs in within a
// server-side session, creates an online and an offline refresh token in it,
// signs out over the end-session endpoint and loads the callback iframe. The
// host declares nothing but the profile: the online refresh token recorded
// the session and is revoked, the offline one recorded none and is kept.
func TestHighSecurityProfileRevokesOnlineRefreshTokensAtLogout(t *testing.T) {
	t.Parallel()
	s := newScene(t, sceneOptions{configure: func(p *integration_common.WicketPipeline) {
		options := godi.GetRequired[*config_options.WicketOptions](p.Root)
		options.ServerSideSessions.Enabled = true
		options.ServerSideSessions.CookieSecure = false
		options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	}})
	s.login()

	token := s.post(integration_common.TokenEndpoint, s.authenticate(fapiClient, url.Values{
		"grant_type":    {wicket.GrantTypeAuthorizationCode},
		"code":          {s.authorizationCode()},
		"redirect_uri":  {redirectUriOf(fapiClient)},
		"code_verifier": {codeVerifier},
	}), http.Header{wicket.DPoPHeaderName: {s.proof()}})
	if token.status != http.StatusOK {
		t.Fatalf("token: status %d body %v", token.status, token.body)
	}
	idToken := token.field("id_token")
	sid := sessionIdOf(t, idToken)

	// The refresh tokens are created through the container's own refresh
	// token service, as a host's own service would, with an access token
	// issued in the session.
	service := godi.GetRequired[services.RefreshTokenService](s.pipeline.Root)
	client := storage_models.NewClient()
	client.ClientId = fapiClient
	client.RequireClientSecret = true
	create := func(scopes ...string) string {
		handle, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{
			Client:           client,
			AuthorizedScopes: scopes,
			AccessToken: &storage_models.Token{Claims: []*claims.Claim{
				claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSessionId), claims.WithClaimValue(sid)),
			}},
		})
		if err != nil {
			t.Fatalf("create refresh token: %v", err)
		}
		return handle
	}
	online := create(wicket.StandardScopesOpenId)
	offline := create(wicket.StandardScopesOpenId, wicket.StandardScopesOfflineAccess)
	store := godi.GetRequired[storage.RefreshTokenStore](s.pipeline.Root)
	if token, err := store.GetRefreshToken(context.Background(), online); err != nil || token.SessionId != sid {
		t.Fatalf("online refresh token before logout: %+v, %v; want it bound to the session", token, err)
	}
	if token, err := store.GetRefreshToken(context.Background(), offline); err != nil || token.SessionId != "" {
		t.Fatalf("offline refresh token before logout: %+v, %v; want it bound to no session", token, err)
	}

	status, location := s.browse(s.pipeline.TestServer.URL + integration_common.EndSessionEndpoint + "?id_token_hint=" + url.QueryEscape(idToken))
	if location == nil || !strings.HasSuffix(location.Path, wicket.UIConstantsDefaultRoutePathsLogout) {
		t.Fatalf("end-session answered %d to %v, want a redirect to the logout page", status, location)
	}
	s.pipeline.LogoutRequest = nil
	if status, _ := s.browse(s.pipeline.TestServer.URL + location.RequestURI()); status != http.StatusOK {
		t.Fatalf("logout page answered %d", status)
	}
	if s.pipeline.LogoutRequest == nil || s.pipeline.LogoutRequest.SignOutIFrameUrl == "" {
		t.Fatal("the logout page offers no callback iframe")
	}
	if status, _ := s.browse(s.pipeline.LogoutRequest.SignOutIFrameUrl); status != http.StatusOK {
		t.Fatalf("callback answered %d", status)
	}

	if _, err := store.GetRefreshToken(context.Background(), online); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("online refresh token after logout: %v, want ErrNotFound", err)
	}
	if _, err := store.GetRefreshToken(context.Background(), offline); err != nil {
		t.Fatalf("offline refresh token after logout: %v", err)
	}
}

// sessionIdOf returns the sid claim of an identity token.
func sessionIdOf(t *testing.T, idToken string) string {
	t.Helper()
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("identity token %q is not a compact JWS", idToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	sid, _ := claims["sid"].(string)
	if sid == "" {
		t.Fatal("identity token issued within a session carries no sid")
	}
	return sid
}
