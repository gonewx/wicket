// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/handlers"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestSetRevokeOnlineRefreshTokensOnLogout(t *testing.T) {
	t.Parallel()

	cfg := NewServerConfig()
	if cfg.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("revocation is in effect by default")
	}
	cfg.SetRevokeOnlineRefreshTokensOnLogout(true)
	if !cfg.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("declared revocation is not reported")
	}
	cfg.SetRevokeOnlineRefreshTokensOnLogout(false)
	if cfg.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("withdrawn revocation is still reported")
	}

	profile := NewServerConfig()
	profile.EnableHighSecurityProfile()
	if !profile.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("the high security profile does not turn the revocation on")
	}
	profile.SetRevokeOnlineRefreshTokensOnLogout(false)
	if !profile.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("an explicit false overrides the high security profile")
	}

	var nilConfig *ServerConfig
	if nilConfig.RevokeOnlineRefreshTokensOnLogout() {
		t.Fatal("nil configuration reports revocation")
	}
}

func TestSetRevokeOnlineRefreshTokensOnLogoutPanicsAfterFreeze(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.Freeze()
	text := panicText(t, func() { cfg.SetRevokeOnlineRefreshTokensOnLogout(true) })
	if !strings.Contains(text, "SetRevokeOnlineRefreshTokensOnLogout") || !strings.Contains(text, "after Freeze") {
		t.Fatalf("panic text %q", text)
	}
}

// Declaring the revocation adds no Freeze requirement: no session cookie
// data protection provider, no further seam.
func TestRevokeOnlineRefreshTokensOnLogoutFreezesWithoutSeams(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.SetRevokeOnlineRefreshTokensOnLogout(true)
	cfg.Freeze()
}

// hasOnlineRefreshTokenRevoker reports whether the resolved callback handler
// was given a revoker.
func hasOnlineRefreshTokenRevoker(t *testing.T, handler *handlers.EndSessionCallbackHandler) bool {
	t.Helper()
	field := reflect.ValueOf(handler).Elem().FieldByName("refreshRevoker")
	if !field.IsValid() {
		t.Fatal("EndSessionCallbackHandler has no refreshRevoker field")
	}
	return !field.IsNil()
}

func TestEndSessionCallbackHandlerAssemblyInstallsTheRevokerOnlyWhenInEffect(t *testing.T) {
	cases := map[string]struct {
		configure func(*ServerConfig)
		freeze    bool
		want      bool
	}{
		"default":               {freeze: true},
		"declared":              {configure: func(c *ServerConfig) { c.SetRevokeOnlineRefreshTokensOnLogout(true) }, freeze: true, want: true},
		"high security profile": {configure: func(c *ServerConfig) { c.EnableHighSecurityProfile() }, want: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := newAssertionRoot(t)
			if tc.configure != nil {
				tc.configure(cfg)
			}
			if tc.freeze {
				cfg.Freeze()
			}
			handler := godi.GetRequired[*handlers.EndSessionCallbackHandler](root)
			if got := hasOnlineRefreshTokenRevoker(t, handler); got != tc.want {
				t.Fatalf("handler has a revoker: %v, want %v", got, tc.want)
			}
		})
	}
}

// The resolved refresh token service records the session of a token
// without offline_access only while the revocation is in effect.
func TestRefreshTokenServiceAssemblyRecordsTheSessionOfOnlineTokens(t *testing.T) {
	cases := map[string]struct {
		declared, profile, subjectChange bool
		scopes                           []string
		want                             string
	}{
		"default, online":                       {scopes: []string{"openid"}},
		"declared, online":                      {declared: true, scopes: []string{"openid"}, want: "session-1"},
		"declared, offline":                     {declared: true, scopes: []string{"openid", wicket.StandardScopesOfflineAccess}},
		"high security profile, online":         {profile: true, scopes: []string{"openid"}, want: "session-1"},
		"declared with subject change, offline": {declared: true, subjectChange: true, scopes: []string{"openid", wicket.StandardScopesOfflineAccess}, want: "session-1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := newAssertionRoot(t)
			cfg.SetRevokeOnlineRefreshTokensOnLogout(tc.declared)
			if tc.subjectChange {
				cfg.SetRevokeGrantsOnSessionSubjectChange(true)
				cfg.SetSessionCookieDataProtectionProvider(&recordingDataProtectionProvider{})
			}
			if tc.profile {
				// The profile's Freeze requires host seams this test does
				// not set up; the service is resolved without Freeze.
				cfg.EnableHighSecurityProfile()
			} else {
				cfg.Freeze()
			}

			client := storage_models.NewClient()
			client.ClientId = "client"
			service := godi.GetRequired[services.RefreshTokenService](root)
			handle, err := service.CreateRefreshToken(context.Background(), &responses_models.RefreshTokenCreationRequest{
				Client:           client,
				AuthorizedScopes: tc.scopes,
				AccessToken: &storage_models.Token{Claims: []*claims.Claim{
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSessionId), claims.WithClaimValue("session-1")),
				}},
			})
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			token, err := godi.GetRequired[storage.RefreshTokenStore](root).GetRefreshToken(context.Background(), handle)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if token.SessionId != tc.want {
				t.Fatalf("recorded session %q, want %q", token.SessionId, tc.want)
			}
		})
	}
}
