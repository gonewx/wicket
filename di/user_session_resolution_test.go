// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
)

// userSessionPaths are the ways a host can take the user session from the
// container: the generated typed accessors of the root and of a scope, and
// every registration of the type.
var userSessionPaths = map[string]func(t *testing.T, root *Root) (godi.Provider, func() services.UserSession){
	"root accessor": func(_ *testing.T, root *Root) (godi.Provider, func() services.UserSession) {
		return root, root.UserSession
	},
	"scope accessor": func(t *testing.T, root *Root) (godi.Provider, func() services.UserSession) {
		s, ok := root.CreateScope().(*RootScope)
		if !ok {
			t.Fatal("the scope is not the generated scope")
		}
		t.Cleanup(func() { _ = s.Close() })
		return s, s.UserSession
	},
	"every registration": func(t *testing.T, root *Root) (godi.Provider, func() services.UserSession) {
		return root, func() services.UserSession {
			all := godi.GetServices[services.UserSession](root)
			if len(all) != 1 {
				t.Fatalf("%d user session registrations, want 1", len(all))
			}
			return all[0]
		}
	},
}

func newUserSessionResolutionRoot(t *testing.T) (*Root, *ServerConfig) {
	t.Helper()
	root, cfg := newAssertionRoot(t)
	options := godi.GetRequired[*config_options.WicketOptions](root)
	if options.ServerSideSessions == nil {
		options.ServerSideSessions = &config_options.ServerSideSessionOptions{}
	}
	options.ServerSideSessions.Enabled = true
	return root, cfg
}

// signInCookie signs alice in on the user session resolved by resolve and
// returns the session id and the session cookie value written.
func signInCookie(t *testing.T, p godi.Provider, resolve func() services.UserSession) (string, string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	current := godi.GetRequired[accessor.HttpContextAccessor](p)
	current.SetRequest(httptest.NewRequest(http.MethodGet, "/", nil))
	writer, ok := current.(accessor.HttpResponseWriterAccessor)
	if !ok {
		t.Fatal("the context accessor exposes no response writer")
	}
	writer.SetResponseWriter(recorder)

	principal := claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{
			claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("alice")),
		}),
	)))
	sessionID, err := resolve().CreateSessionId(context.Background(), principal, nil)
	if err != nil {
		t.Fatalf("CreateSessionId: %v", err)
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Value != "" {
			return sessionID, cookie.Value
		}
	}
	t.Fatal("no session cookie written")
	return "", ""
}

// While the revocation is declared, every path yields the user session the
// resolution by type yields: its session cookie carries the protected
// session id, not the session id.
func TestUserSessionPathsCarryTheRevocation(t *testing.T) {
	for name, path := range userSessionPaths {
		t.Run(name, func(t *testing.T) {
			root, cfg := newUserSessionResolutionRoot(t)
			cfg.SetRevokeGrantsOnSessionSubjectChange(true)
			provider := &recordingDataProtectionProvider{}
			cfg.SetSessionCookieDataProtectionProvider(provider)
			cfg.Freeze()

			p, resolve := path(t, root)
			sessionID, value := signInCookie(t, p, resolve)
			if sessionID == "" || value == sessionID || strings.Contains(value, sessionID) {
				t.Fatalf("session cookie %q carries the session id %q", value, sessionID)
			}
			if got := provider.created(); strings.Join(got, ",") != SessionCookieProtectionPurpose {
				t.Fatalf("protectors created for %v, want [%s]", got, SessionCookieProtectionPurpose)
			}
		})
	}
}

// While the revocation is not declared, every path yields the user session
// without it: its session cookie carries the session id.
func TestUserSessionPathsWithoutTheRevocation(t *testing.T) {
	for name, path := range userSessionPaths {
		t.Run(name, func(t *testing.T) {
			root, cfg := newUserSessionResolutionRoot(t)
			provider := &recordingDataProtectionProvider{}
			cfg.SetSessionCookieDataProtectionProvider(provider)
			cfg.Freeze()

			p, resolve := path(t, root)
			sessionID, value := signInCookie(t, p, resolve)
			if sessionID == "" || value != sessionID {
				t.Fatalf("session cookie %q, want the session id %q", value, sessionID)
			}
			if got := provider.created(); len(got) != 0 {
				t.Fatalf("protectors created for %v, want none", got)
			}
		})
	}
}

// A declared revocation without a usable session cookie protector panics on
// every path, as the resolution by type does.
func TestUserSessionPathsRequireTheSessionCookieProtector(t *testing.T) {
	for name, path := range userSessionPaths {
		t.Run(name, func(t *testing.T) {
			root, cfg := newUserSessionResolutionRoot(t)
			cfg.SetRevokeGrantsOnSessionSubjectChange(true)

			_, resolve := path(t, root)
			text := panicText(t, func() { resolve() })
			if !strings.Contains(text, `"session cookie data protection"`) {
				t.Fatalf("panic %q does not name the session cookie data protection seam", text)
			}
		})
	}
}
