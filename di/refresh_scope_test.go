// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

const refreshScopes = "openid api.read billing.read loose offline_access"

// refreshServer serves a client that may refresh tokens for two API resources.
func refreshServer(t *testing.T, configure func(*setup)) (http.Handler, *setup) {
	t.Helper()
	var made *setup
	h := tokenServer(t, func(s *setup) {
		made = s
		s.client.AllowedScopes = []string{"openid", "api.read", "billing.read", "loose", "admin"}
		s.client.RefreshTokenUsage = wicket.TokenUsageReUse
		s.resource.UserClaims = []string{"role"}
		billing := models.NewApiResource()
		billing.Name, billing.Scopes = "https://billing.example", []string{"billing.read"}
		s.more = append(s.more, billing)
		var scopes []*models.ApiScope
		for _, name := range []string{"api.read", "billing.read", "loose", "admin"} {
			scope := models.NewApiScope()
			scope.Name = name
			scopes = append(scopes, scope)
		}
		s.config.SetApiScopes(scopes)
		s.config.SetResourceOwnerValidator(passwords{})
		if configure != nil {
			configure(s)
		}
	})
	return h, made
}

func scopesOf(value any) string {
	var list []string
	switch v := value.(type) {
	case string:
		list = strings.Fields(v)
	case []any:
		for _, item := range v {
			list = append(list, fmt.Sprint(item))
		}
	}
	slices.Sort(list)
	return strings.Join(list, " ")
}

func issueRefreshToken(t *testing.T, h http.Handler, scope string, more ...string) string {
	t.Helper()
	code, body := post(h, "/connect/token", append([]string{"grant_type", "password", "username", "a", "password", "b", "scope", scope}, more...)...)
	if code != 200 || body["refresh_token"] == nil {
		t.Fatalf("issue: %d %v", code, body)
	}
	return fmt.Sprint(body["refresh_token"])
}

func refresh(h http.Handler, token string, more ...string) (int, map[string]any) {
	return post(h, "/connect/token", append([]string{"grant_type", "refresh_token", "refresh_token", token}, more...)...)
}

func TestRefreshNarrowsTheScope(t *testing.T) {
	for _, consumption := range []services.RefreshTokenConsumption{services.RefreshTokenKeptOnRedemption, services.RefreshTokenRemovedOnRedemption, services.RefreshTokenMarkedOnRedemption} {
		for _, update := range []bool{false, true} {
			t.Run(fmt.Sprintf("consumption=%d update=%v", consumption, update), func(t *testing.T) {
				h, _ := refreshServer(t, func(s *setup) {
					s.config.SetRefreshTokenConsumption(consumption)
					s.client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
					s.client.UpdateAccessTokenClaimsOnRefresh = update
				})
				token := issueRefreshToken(t, h, refreshScopes)
				check := func(scope, wantScope, wantAudience string, idToken bool) {
					t.Helper()
					var more []string
					if scope != "" {
						more = []string{"scope", scope}
					}
					code, body := refresh(h, token, more...)
					if code != 200 {
						t.Fatalf("scope %q: %d %v", scope, code, body)
					}
					token = fmt.Sprint(body["refresh_token"])
					access := jwtPart(t, body["access_token"], 1)
					if got := scopesOf(body["scope"]); got != wantScope {
						t.Errorf("scope %q: response has %q", scope, got)
					}
					if got := scopesOf(access["scope"]); got != wantScope {
						t.Errorf("scope %q: token has %q", scope, got)
					}
					if got := scopesOf(access["aud"]); got != wantAudience {
						t.Errorf("scope %q: aud %q", scope, got)
					}
					if got := access["role"] != nil; got != strings.Contains(wantAudience, "orders") {
						t.Errorf("scope %q: role %v", scope, access["role"])
					}
					if got := body["id_token"] != nil; got != idToken {
						t.Errorf("scope %q: identity token %v", scope, got)
					}
				}
				all := "api.read billing.read loose offline_access openid"
				check("billing.read", "billing.read", "https://billing.example", false)
				// The scopes left out come back: the grant was not narrowed.
				check("", all, "https://billing.example orders", true)
				check("openid  api.read", "api.read openid", "orders", true)
				check(refreshScopes, all, "https://billing.example orders", true)
				check("loose", "loose", "", false)
				check("", all, "https://billing.example orders", true)
			})
		}
	}
}

func TestRefreshRefusesScopesOutsideTheGrant(t *testing.T) {
	for _, consumption := range []services.RefreshTokenConsumption{services.RefreshTokenKeptOnRedemption, services.RefreshTokenRemovedOnRedemption, services.RefreshTokenMarkedOnRedemption} {
		h, _ := refreshServer(t, func(s *setup) {
			s.config.SetRefreshTokenConsumption(consumption)
			s.client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
		})
		token := issueRefreshToken(t, h, "openid api.read offline_access")
		for _, scope := range []string{"admin", "api.read admin", "api.read unknown", "API.READ", "offline_access", strings.Repeat("x", 400), strings.Repeat(" ", 400)} {
			if code, body := refresh(h, token, "scope", scope); code != 400 || body["error"] != "invalid_scope" {
				t.Errorf("consumption %d, scope %.20q: %d %v", consumption, scope, code, body)
			}
		}
		// A refused request does not spend the refresh token.
		if code, body := refresh(h, token); code != 200 {
			t.Errorf("consumption %d: %d %v", consumption, code, body)
		}
	}
}

func TestRefreshNarrowsScopeAndResourceTogether(t *testing.T) {
	const orders, billing = "https://orders.example", "https://billing.example"
	for _, update := range []bool{false, true} {
		t.Run(fmt.Sprintf("update=%v", update), func(t *testing.T) {
			var root *di.Root
			h, s := refreshServer(t, func(s *setup) {
				root = s.root
				s.config.SetClientStore(&changingClient{client: s.client})
				_ = s.client.SetAllowedGrantTypes([]string{"authorization_code"})
				s.client.RedirectUris = []string{"https://app.example/cb"}
				s.client.RequirePkce = false
				s.client.UpdateAccessTokenClaimsOnRefresh = update
				s.resource.Name = orders
			})
			inScope(t, root, func(codes storage.AuthorizationCodeStore) error {
				return codes.StoreAuthorizationCode(context.Background(), "the-code", &models.AuthorizationCode{
					CreationTime: time.Now(), Lifetime: 300, ClientId: "app", Subject: person(""),
					RequestedScopes: []string{"api.read", "billing.read", "offline_access"}, RequestedResourceGaps: []string{orders, billing},
					RedirectUri: "https://app.example/cb",
				})
			})
			code, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb", "resource", orders)
			if code != 200 {
				t.Fatalf("issue: %d %v", code, body)
			}
			token := fmt.Sprint(body["refresh_token"])

			if code, body := refresh(h, token, "resource", billing, "scope", "api.read"); code != 400 || body["error"] != "invalid_target" {
				t.Errorf("scope of another resource: %d %v", code, body)
			}
			code, body = refresh(h, token, "resource", billing, "scope", "billing.read")
			if got := scopesOf(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != billing || scopesOf(body["scope"]) != "billing.read" {
				t.Errorf("both: %d %v aud %s", code, body, got)
			}

			// A resource whose scopes are all withdrawn does not stop the others.
			s.client.AllowedScopes = []string{"api.read"}
			code, body = refresh(h, token, "resource", orders)
			if got := scopesOf(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != orders {
				t.Errorf("remaining resource: %d %v aud %s", code, body, got)
			}
			if code, body := refresh(h, token, "resource", billing); code != 400 || body["error"] != "invalid_target" {
				t.Errorf("withdrawn resource: %d %v", code, body)
			}
		})
	}
}

// The first token for a resource may be a narrowed one. It must not become
// what later refreshes start from.
func TestNarrowedFirstTokenOfAResourceIsNotKept(t *testing.T) {
	h, _ := refreshServer(t, func(s *setup) {
		s.more[0].Scopes = []string{"billing.read", "admin"}
	})
	const billing = "https://billing.example"
	token := issueRefreshToken(t, h, "billing.read admin offline_access", "resource", billing)
	if code, body := refresh(h, token, "scope", "admin"); code != 200 || scopesOf(jwtPart(t, body["access_token"], 1)["scope"]) != "admin" {
		t.Fatalf("narrowed: %d %v", code, body)
	}
	code, body := refresh(h, token)
	if got := scopesOf(jwtPart(t, body["access_token"], 1)["scope"]); code != 200 || got != "admin billing.read offline_access" {
		t.Errorf("full: %d %v token has %q", code, body, got)
	}
}

// The same holds for a first token issued while a scope is withdrawn.
func TestFirstTokenOfAResourceWithoutAWithdrawnScopeIsNotKept(t *testing.T) {
	const billing = "https://billing.example"
	for _, update := range []bool{false, true} {
		for _, first := range [][]string{nil, {"scope", "billing.read admin"}} {
			t.Run(fmt.Sprintf("update=%v first=%v", update, first), func(t *testing.T) {
				h, s := refreshServer(t, func(s *setup) {
					s.config.SetClientStore(&changingClient{client: s.client})
					s.client.UpdateAccessTokenClaimsOnRefresh = update
					s.more[0].Scopes = []string{"billing.read", "admin"}
				})
				token := issueRefreshToken(t, h, "billing.read admin offline_access", "resource", billing)
				check := func(want string, more ...string) {
					t.Helper()
					code, body := refresh(h, token, more...)
					if code != 200 {
						t.Fatalf("%v: %d %v", more, code, body)
					}
					access := jwtPart(t, body["access_token"], 1)
					if scopesOf(body["scope"]) != want || scopesOf(access["scope"]) != want || scopesOf(access["aud"]) != billing {
						t.Errorf("%v: response has %q, token %q for %v", more, scopesOf(body["scope"]), scopesOf(access["scope"]), access["aud"])
					}
				}
				allowed := s.client.AllowedScopes
				s.client.AllowedScopes = []string{"billing.read"}
				if first == nil {
					check("billing.read offline_access")
				} else {
					check("billing.read", first...)
				}
				s.client.AllowedScopes = allowed
				check("admin", "scope", "admin")
				check("admin billing.read offline_access")
				check("admin billing.read offline_access")
				check("admin", "scope", "admin")
			})
		}
	}
}

// A withdrawn scope is not a narrower request: the audience of a resource that
// has become isolated stays.
func TestWithdrawnScopeKeepsTheAudienceOfAnIsolatedResource(t *testing.T) {
	h, s := refreshServer(t, func(s *setup) { s.config.SetClientStore(&changingClient{client: s.client}) })
	token := issueRefreshToken(t, h, refreshScopes)
	s.more[0].RequireResourceGap = true
	s.client.AllowedScopes = slices.DeleteFunc(slices.Clone(s.client.AllowedScopes), func(n string) bool { return n == "loose" })
	code, body := refresh(h, token)
	if got := scopesOf(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != "https://billing.example orders" {
		t.Errorf("%d %v aud %q", code, body, got)
	}
	code, body = refresh(h, token, "scope", "openid api.read")
	if got := scopesOf(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != "orders" {
		t.Errorf("narrowed: %d %v aud %q", code, body, got)
	}
}

func TestRefreshLeavesOutWithdrawnScopes(t *testing.T) {
	for name, withdraw := range map[string]func(*setup){
		"no longer allowed": func(s *setup) {
			s.client.AllowedScopes = slices.DeleteFunc(slices.Clone(s.client.AllowedScopes), func(n string) bool { return n == "billing.read" })
		},
		"disabled": func(s *setup) {
			for _, scope := range s.config.ApiScopes() {
				if scope.Name == "billing.read" {
					scope.Enabled = false
				}
			}
		},
	} {
		for _, update := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s update=%v", name, update), func(t *testing.T) {
				h, s := refreshServer(t, func(s *setup) {
					s.config.SetClientStore(&changingClient{client: s.client})
					s.client.UpdateAccessTokenClaimsOnRefresh = update
				})
				token := issueRefreshToken(t, h, refreshScopes)
				only := issueRefreshToken(t, h, "billing.read offline_access")
				withdraw(s)
				for _, more := range [][]string{nil, {"scope", refreshScopes}} {
					code, body := refresh(h, token, more...)
					access := jwtPart(t, body["access_token"], 1)
					if code != 200 || scopesOf(body["scope"]) != "api.read loose offline_access openid" ||
						scopesOf(access["scope"]) != scopesOf(body["scope"]) || scopesOf(access["aud"]) != "orders" {
						t.Errorf("%v: %d %v %v", more, code, body, access)
					}
				}
				if code, body := refresh(h, token, "scope", "billing.read"); code != 400 || body["error"] != "invalid_scope" {
					t.Errorf("only the withdrawn one: %d %v", code, body)
				}
				if code, body := refresh(h, only); code != 400 || body["error"] != "invalid_grant" {
					t.Errorf("nothing left: %d %v", code, body)
				}
			})
		}
	}
}

func TestRefreshEndsWithOfflineAccess(t *testing.T) {
	h, s := refreshServer(t, func(s *setup) { s.config.SetClientStore(&changingClient{client: s.client}) })
	token := issueRefreshToken(t, h, refreshScopes)
	s.client.AllowOfflineAccess = false
	if code, body := refresh(h, token); code != 400 || body["error"] != "invalid_grant" {
		t.Errorf("%d %v", code, body)
	}
}

func TestRefreshWithoutOpenIdReturnsNoIdentityToken(t *testing.T) {
	h, s := refreshServer(t, func(s *setup) { s.config.SetClientStore(&changingClient{client: s.client}) })
	token := issueRefreshToken(t, h, refreshScopes)
	s.client.AllowedScopes = []string{"api.read"}
	if code, body := refresh(h, token); code != 200 || body["id_token"] != nil {
		t.Errorf("%d %v", code, body)
	}
}

// Requests that redeem one refresh token at the same time each get the scope
// they asked for, and none changes what the refresh token authorizes.
func TestConcurrentRefreshesKeepTheirOwnScope(t *testing.T) {
	const all = "api.read billing.read loose offline_access openid"
	wanted := map[string][2]string{
		"":                {all, "https://billing.example orders"},
		"billing.read":    {"billing.read", "https://billing.example"},
		"openid api.read": {"api.read openid", "orders"},
		"loose":           {"loose", ""},
	}
	type answer struct {
		scope string
		code  int
		body  map[string]any
	}
	for _, consumption := range []services.RefreshTokenConsumption{services.RefreshTokenKeptOnRedemption, services.RefreshTokenRemovedOnRedemption, services.RefreshTokenMarkedOnRedemption} {
		for _, update := range []bool{false, true} {
			t.Run(fmt.Sprintf("consumption=%d update=%v", consumption, update), func(t *testing.T) {
				h, _ := refreshServer(t, func(s *setup) {
					s.config.SetRefreshTokenConsumption(consumption)
					s.client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
					s.client.UpdateAccessTokenClaimsOnRefresh = update
				})
				for range 3 {
					token := issueRefreshToken(t, h, refreshScopes)
					answers := make(chan answer, 4*len(wanted))
					var group sync.WaitGroup
					for scope := range wanted {
						for range 4 {
							group.Go(func() {
								var more []string
								if scope != "" {
									more = []string{"scope", scope}
								}
								code, body := refresh(h, token, more...)
								answers <- answer{scope, code, body}
							})
						}
					}
					group.Wait()
					close(answers)
					succeeded, next := 0, ""
					for got := range answers {
						if got.code != 200 {
							if got.body["error"] != "invalid_grant" {
								t.Errorf("scope %q: %d %v", got.scope, got.code, got.body)
							}
							continue
						}
						succeeded++
						next = fmt.Sprint(got.body["refresh_token"])
						access, want := jwtPart(t, got.body["access_token"], 1), wanted[got.scope]
						if scopesOf(got.body["scope"]) != want[0] || scopesOf(access["scope"]) != want[0] || scopesOf(access["aud"]) != want[1] {
							t.Errorf("scope %q: response has %q, token %q for %v", got.scope, scopesOf(got.body["scope"]), scopesOf(access["scope"]), access["aud"])
						}
					}
					if consumption == services.RefreshTokenKeptOnRedemption && succeeded != 4*len(wanted) || consumption != services.RefreshTokenKeptOnRedemption && succeeded != 1 {
						t.Errorf("%d requests succeeded", succeeded)
					}
					if consumption == services.RefreshTokenMarkedOnRedemption {
						// The requests that came too late count as a replay,
						// which revokes the token issued to the first one.
						continue
					}
					code, body := refresh(h, next)
					if code != 200 || scopesOf(jwtPart(t, body["access_token"], 1)["scope"]) != all {
						t.Fatalf("the grant changed: %d %v", code, body)
					}
				}
			})
		}
	}
}

// Without a resource parameter a scope that belongs only to isolated API
// resources makes no token. A refresh that asks for nothing else is refused, as
// the authorization endpoint refuses it, and does not spend the refresh token.
func TestRefreshForIsolatedScopesNeedsAResource(t *testing.T) {
	const orders, billing = "https://orders.example", "https://billing.example"
	for _, consumption := range []services.RefreshTokenConsumption{services.RefreshTokenKeptOnRedemption, services.RefreshTokenRemovedOnRedemption, services.RefreshTokenMarkedOnRedemption} {
		for _, update := range []bool{false, true} {
			t.Run(fmt.Sprintf("consumption=%d update=%v", consumption, update), func(t *testing.T) {
				var root *di.Root
				h, _ := refreshServer(t, func(s *setup) {
					root = s.root
					s.config.SetRefreshTokenConsumption(consumption)
					_ = s.client.SetAllowedGrantTypes([]string{"authorization_code"})
					s.client.RedirectUris = []string{"https://app.example/cb"}
					s.client.RequirePkce = false
					s.client.RefreshTokenUsage = wicket.TokenUsageOneTimeOnly
					s.client.UpdateAccessTokenClaimsOnRefresh = update
					s.resource.Name = orders
					s.more[0].RequireResourceGap = true
				})
				issue := func(resources []string, scopes ...string) string {
					t.Helper()
					inScope(t, root, func(codes storage.AuthorizationCodeStore) error {
						return codes.StoreAuthorizationCode(context.Background(), scopes[0], &models.AuthorizationCode{
							CreationTime: time.Now(), Lifetime: 300, ClientId: "app", Subject: person(""),
							RequestedScopes: scopes, RequestedResourceGaps: resources, RedirectUri: "https://app.example/cb",
						})
					})
					code, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", scopes[0], "redirect_uri", "https://app.example/cb")
					if code != 200 {
						t.Fatalf("issue: %d %v", code, body)
					}
					return fmt.Sprint(body["refresh_token"])
				}
				token := issue([]string{orders, billing}, "openid", "api.read", "billing.read", "offline_access")
				check := func(want, audience string, more ...string) {
					t.Helper()
					code, body := refresh(h, token, more...)
					access := jwtPart(t, body["access_token"], 1)
					if code != 200 || scopesOf(body["scope"]) != want || scopesOf(access["scope"]) != want || scopesOf(access["aud"]) != audience {
						t.Fatalf("%v: %d %v %v", more, code, body, access)
					}
					token = fmt.Sprint(body["refresh_token"])
				}

				code, body := refresh(h, token, "scope", "billing.read")
				if code != 400 || body["error"] != "invalid_target" || body["error_description"] != "The requested scope belongs only to isolated resources" {
					t.Fatalf("isolated scope alone: %d %v", code, body)
				}
				// The refresh token was not spent.
				check("billing.read", billing, "scope", "billing.read", "resource", billing)

				// Anything else that is left makes a token.
				check("api.read", orders, "scope", "billing.read api.read")
				check("openid", "", "scope", "billing.read openid")
				check("offline_access", "", "scope", "billing.read offline_access")
				check("api.read offline_access openid", orders)

				// Nor is a request without the parameter refused.
				token = issue([]string{billing}, "billing.read", "offline_access")
				check("offline_access", "")
			})
		}
	}
}
