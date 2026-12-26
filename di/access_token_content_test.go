// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestAccessTokenAudience(t *testing.T) {
	for _, tc := range []struct {
		on    bool
		scope string
		want  string
	}{{true, "loose", "[https://issuer.example]"}, {true, "api.read", "[orders]"}, {true, "api.read loose", "[orders]"}, {false, "loose", "<nil>"}} {
		h := tokenServer(t, func(s *setup) { s.options.EmitStaticAudienceClaim = tc.on })
		code, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", tc.scope)
		if got := fmt.Sprint(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != tc.want {
			t.Errorf("%+v: %d aud %s", tc, code, got)
		}
	}
}

// A client with an empty entry in Claims is not served, whether it comes from
// the configuration or from a store of the host.
func TestClientWithAnEmptyClaimIsRefused(t *testing.T) {
	for name, configure := range map[string]func(*setup){
		"static": func(*setup) {},
		"store":  func(s *setup) { s.config.SetClientStore(&changingClient{client: s.client}) },
	} {
		t.Run(name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
				s.client.Claims = []*models.ClientClaim{{Type: "tier", Value: "gold"}, nil}
				configure(s)
			})
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v", r)
				}
			}()
			code, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
			if code != 400 || body["error"] != "invalid_client" || body["access_token"] != nil {
				t.Errorf("%d %v", code, body)
			}
			if !strings.Contains(logs.String(), "client has a nil element in Claims") {
				t.Errorf("no reason logged: %s", logs)
			}
		})
	}
}

// Readers that ignore the case of a name take Sub for sub.
func TestClientClaimsAreReservedInAnyCase(t *testing.T) {
	names := []string{"Sub", "AUD", "Client_Id", "SID", "Acr", "Active", "UserName", "Token_Type", "ACT"}
	for _, kind := range []wicket.AccessTokenType{wicket.AccessTokenTypeJwt, wicket.AccessTokenTypeReference} {
		h := tokenServer(t, func(s *setup) {
			s.client.AccessTokenType, s.client.ClientClaimsPrefix = kind, ""
			s.client.Claims = []*models.ClientClaim{{Type: "Tier", Value: "gold"}}
			for _, name := range names {
				s.client.Claims = append(s.client.Claims, &models.ClientClaim{Type: name, Value: "forged"})
			}
			s.resource.ApiSecrets = []*models.Secret{{Value: utils.Sha256("api"), Type: "SharedSecret"}}
		})
		_, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
		_, answer := post(h, "/connect/introspect", "client_id", "orders", "client_secret", "api", "token", fmt.Sprint(body["access_token"]))
		documents := []map[string]any{answer}
		if kind == wicket.AccessTokenTypeJwt {
			documents = append(documents, jwtPart(t, body["access_token"], 1))
		}
		for _, document := range documents {
			if document["Tier"] != "gold" || strings.Contains(fmt.Sprint(document), "forged") {
				t.Errorf("%v: %v", kind, document)
			}
		}
	}
}

// A refresh token keeps the audience its access token was first issued with.
func TestRefreshKeepsTheAudience(t *testing.T) {
	var options *config_options.WicketOptions
	h := tokenServer(t, func(s *setup) {
		options = s.options
		s.client.RefreshTokenUsage = wicket.TokenUsageReUse
		s.config.SetResourceOwnerValidator(passwords{})
	})
	for _, first := range []bool{false, true} {
		options.EmitStaticAudienceClaim = first
		_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "loose offline_access")
		issued := fmt.Sprint(jwtPart(t, body["access_token"], 1)["aud"])
		options.EmitStaticAudienceClaim = !first
		code, body := post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
		if got := fmt.Sprint(jwtPart(t, body["access_token"], 1)["aud"]); code != 200 || got != issued || (got == "[https://issuer.example]") != first {
			t.Errorf("first=%v: %d issued for %s, refreshed for %s", first, code, issued, got)
		}
	}
}

func TestClientClaims(t *testing.T) {
	for _, always := range []bool{false, true} {
		for _, prefix := range []string{"client_", ""} {
			h := tokenServer(t, func(s *setup) {
				s.client.Claims = []*models.ClientClaim{{Type: "tier", Value: "gold"}, {Type: "sub", Value: "admin"}, {Type: "aud", Value: "x"}, {Type: "sid", Value: "x"}, {Type: "acr", Value: "x"}, {Type: "role", Value: "admin"}, {Type: "iss", Value: "x"}, {Type: "client_id", Value: "x"}, {Type: "cnf", Value: "x"}, {Type: "nonce", Value: "x"}}
				s.client.AlwaysSendClientClaims, s.client.ClientClaimsPrefix = always, prefix
				s.resource.UserClaims = []string{"role"}
				s.config.SetResourceOwnerValidator(passwords{})
			})
			_, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
			token := jwtPart(t, body["access_token"], 1)
			if token[prefix+"tier"] != "gold" || prefix == "" && (token["sub"] != nil || token["sid"] != nil || token["acr"] != nil || fmt.Sprint(token["aud"]) != "[orders]") {
				t.Errorf("always=%v prefix=%q client: %v", always, prefix, token)
			}
			if token["iss"] != "https://issuer.example" || token["client_id"] != "app" || token["cnf"] != nil || token["nonce"] != nil {
				t.Errorf("always=%v prefix=%q replaces a claim of the server: %v", always, prefix, token)
			}
			code, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read offline_access")
			token = jwtPart(t, body["access_token"], 1)
			check := func(stage string) {
				if code != 200 || (token[prefix+"tier"] == "gold") != (always && prefix != "") || token["sub"] != "alice" || token["role"] != "reader" {
					t.Errorf("always=%v prefix=%q %s: %d %v", always, prefix, stage, code, token)
				}
			}
			check("issued")
			code, body = post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
			token = jwtPart(t, body["access_token"], 1)
			check("refreshed")
		}
	}
}

// person is a user with a sub and, when role is not empty, a role.
func person(role string) *claims.ClaimsPrincipal {
	list := []*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice"))}
	if role != "" {
		list = append(list, claims.NewClaim(claims.WithClaimType("role"), claims.WithClaimValue(role)))
	}
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithAuthenticationType("x"), claims.WithClaims(list))))
}

type personPassword struct{ role string }

func (p personPassword) Validate(ctx *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	ctx.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(person(p.role)))
	return nil
}

type personGrant struct{}

func (personGrant) GrantType() string { return "urn:example:grant" }

func (personGrant) Validate(c *validators_contexts.ExtensionGrantValidationContext) error {
	c.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(person("")))
	return nil
}

func inScope[T any](t *testing.T, root *di.Root, use func(T) error) {
	t.Helper()
	scope := root.CreateScope()
	defer func() { _ = scope.Close() }()
	if err := use(godi.GetRequired[T](scope)); err != nil {
		t.Fatal(err)
	}
}

// Every way to a token of a user, with a client whose claims would make alice
// an administrator.
func TestClientClaimsNeverPassForThoseOfAUser(t *testing.T) {
	const scopes = "openid api.read offline_access"
	for _, prefix := range []string{"", "client_"} {
		for _, update := range []bool{false, true} {
			t.Run(fmt.Sprintf("prefix=%q update=%v", prefix, update), func(t *testing.T) {
				var root *di.Root
				var h = tokenServer(t, func(s *setup) {
					root = s.root
					_ = s.client.SetAllowedGrantTypes([]string{"authorization_code", wicket.GrantTypeBackchannelAuthentication, wicket.GrantTypeDeviceCode, "urn:example:grant", "password"})
					s.client.RedirectUris = []string{"https://app.example/cb"}
					s.client.RequirePkce = false
					s.client.UpdateAccessTokenClaimsOnRefresh = update
					s.client.RefreshTokenUsage = wicket.TokenUsageReUse
					s.client.AlwaysSendClientClaims, s.client.ClientClaimsPrefix = true, prefix
					for _, name := range []string{"role", "email", "name", "username", "act"} {
						s.client.Claims = append(s.client.Claims, &models.ClientClaim{Type: name, Value: "admin"})
					}
					s.resource.UserClaims = []string{"role", "email", "name"}
					s.config.SetResourceOwnerValidator(personPassword{})
					s.config.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{personGrant{}})
					s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{})
				})
				redeem := map[string]func() []string{
					"password": func() []string {
						return []string{"grant_type", "password", "username", "a", "password", "b", "scope", scopes}
					},
					"extension": func() []string { return []string{"grant_type", "urn:example:grant", "scope", scopes} },
					"code": func() []string {
						inScope(t, root, func(codes storage.AuthorizationCodeStore) error {
							return codes.StoreAuthorizationCode(context.Background(), "the-code", &models.AuthorizationCode{
								CreationTime: time.Now(), Lifetime: 300, ClientId: "app", Subject: person(""), IsOpenId: true,
								RequestedScopes: strings.Fields(scopes), RedirectUri: "https://app.example/cb", SessionId: "session",
							})
						})
						return []string{"grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb"}
					},
					"device": func() []string {
						_, body := post(h, "/connect/deviceauthorization", "scope", scopes)
						inScope(t, root, func(device services.DeviceFlowInteractionService) error {
							return device.Approve(context.Background(), fmt.Sprint(body["user_code"]), person(""), "", strings.Fields(scopes))
						})
						return []string{"grant_type", wicket.GrantTypeDeviceCode, "device_code", fmt.Sprint(body["device_code"])}
					},
					"ciba": func() []string {
						_, body := post(h, "/connect/ciba", "scope", scopes, "login_hint", "alice")
						id := fmt.Sprint(body["auth_req_id"])
						if err := root.NewBackchannelAuthenticationDecisionService().Approve(context.Background(), id, nil, strings.Fields(scopes)); err != nil {
							t.Fatal(err)
						}
						return []string{"grant_type", wicket.GrantTypeBackchannelAuthentication, "auth_req_id", id}
					},
				}
				check := func(flow string, code int, body map[string]any) {
					t.Helper()
					token := jwtPart(t, body["access_token"], 1)
					if code != 200 || token["sub"] != "alice" {
						t.Errorf("%s: %d %v", flow, code, body)
						return
					}
					for _, name := range []string{"role", "email", "name", "username", "act"} {
						if token[name] != nil {
							t.Errorf("%s: alice has %s=%v", flow, name, token[name])
						}
						if want := prefix != ""; (token["client_"+name] == "admin") != want {
							t.Errorf("%s: client_%s=%v", flow, name, token["client_"+name])
						}
					}
					for name := range jwtPart(t, body["id_token"], 1) {
						if strings.HasPrefix(name, "client_") {
							t.Errorf("%s: identity token holds %s", flow, name)
						}
					}
				}
				for flow, form := range redeem {
					code, body := post(h, "/connect/token", form()...)
					check(flow, code, body)
					code, body = post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
					check(flow+", refreshed", code, body)
				}
			})
		}
	}
}

// The role of the user is no longer released; that the client has the same one
// does not keep it.
func TestWithdrawnUserClaimIsNotKeptByTheClient(t *testing.T) {
	var resource *models.ApiResource
	h := tokenServer(t, func(s *setup) {
		resource = s.resource
		s.resource.UserClaims = []string{"role"}
		s.client.AlwaysSendClientClaims, s.client.ClientClaimsPrefix = true, ""
		s.client.Claims = []*models.ClientClaim{{Type: "role", Value: "admin"}}
		s.config.SetResourceOwnerValidator(personPassword{role: "admin"})
	})
	_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read offline_access")
	if token := jwtPart(t, body["access_token"], 1); token["role"] != "admin" {
		t.Fatalf("issued: %v", token)
	}
	resource.UserClaims = nil
	code, body := post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
	if token := jwtPart(t, body["access_token"], 1); code != 200 || token["role"] != nil {
		t.Errorf("refreshed: %d %v", code, token)
	}
}

func TestReferenceTokenContent(t *testing.T) {
	h := tokenServer(t, func(s *setup) {
		s.options.EmitStaticAudienceClaim = true
		s.client.AccessTokenType = wicket.AccessTokenTypeReference
		s.client.ClientClaimsPrefix = ""
		s.client.Claims = []*models.ClientClaim{{Type: "tier", Value: "gold"}, {Type: "username", Value: "root"}, {Type: "token_type", Value: "x"}, {Type: "act", Value: "x"}, {Type: "active", Value: "x"}}
		s.resource.Scopes = []string{"api.read"}
		s.resource.ApiSecrets = []*models.Secret{{Value: utils.Sha256("api"), Type: "SharedSecret"}}
	})
	_, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read loose")
	_, answer := post(h, "/connect/introspect", "client_id", "orders", "client_secret", "api", "token", fmt.Sprint(body["access_token"]))
	if answer["active"] != true || answer["tier"] != "gold" || answer["username"] != nil || answer["act"] != nil || answer["token_type"] == "x" || fmt.Sprint(answer["aud"]) != "orders" && fmt.Sprint(answer["aud"]) != "[orders]" {
		t.Errorf("%v", answer)
	}
}

func TestReferenceTokenDefaultAudience(t *testing.T) {
	for _, on := range []bool{true, false} {
		var root *di.Root
		h := tokenServer(t, func(s *setup) {
			root = s.root
			s.options.EmitStaticAudienceClaim = on
			s.client.AccessTokenType = wicket.AccessTokenTypeReference
		})
		_, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "loose")
		inScope(t, root, func(tokens storage.ReferenceTokenStore) error {
			token, err := tokens.GetReferenceToken(context.Background(), fmt.Sprint(body["access_token"]))
			if err != nil {
				return err
			}
			if got := fmt.Sprint(token.Audiences); got != map[bool]string{true: "[https://issuer.example]", false: "[]"}[on] {
				t.Errorf("on=%v: saved for %s", on, got)
			}
			return nil
		})
	}
}

// A claim of the user keeps its name also when the prefix makes a claim of the
// client collide with it.
func TestClientClaimYieldsToTheUser(t *testing.T) {
	h := tokenServer(t, func(s *setup) {
		s.resource.UserClaims = []string{"role"}
		s.client.AlwaysSendClientClaims, s.client.ClientClaimsPrefix = true, "ro"
		s.client.Claims = []*models.ClientClaim{{Type: "le", Value: "admin"}, {Type: "LE", Value: "admin"}, {Type: "ute", Value: "north"}}
		s.config.SetResourceOwnerValidator(personPassword{role: "reader"})
	})
	_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read")
	if token := jwtPart(t, body["access_token"], 1); token["role"] != "reader" || token["roLE"] != nil || token["route"] != "north" {
		t.Errorf("%v", token)
	}
}

// A refreshed token follows the client as it is now, without gaining claims.
func TestRefreshFollowsTheClaimsOfTheClient(t *testing.T) {
	claim := func(name, value string) *models.ClientClaim { return &models.ClientClaim{Type: name, Value: value} }
	for name, tc := range map[string]struct {
		change func(*models.Client)
		want   string
	}{
		"unchanged": {func(*models.Client) {}, "gold north <nil>"},
		"removed":   {func(c *models.Client) { c.Claims = c.Claims[:1] }, "gold <nil> <nil>"},
		"other value": {func(c *models.Client) {
			c.Claims = []*models.ClientClaim{claim("tier", "silver"), claim("zone", "north")}
		}, "<nil> north <nil>"},
		"added":         {func(c *models.Client) { c.Claims = append(c.Claims, claim("extra", "x")) }, "gold north <nil>"},
		"no prefix":     {func(c *models.Client) { c.ClientClaimsPrefix = "" }, "<nil> <nil> <nil>"},
		"not for users": {func(c *models.Client) { c.AlwaysSendClientClaims = false }, "<nil> <nil> <nil>"},
	} {
		t.Run(name, func(t *testing.T) {
			client := models.NewClient()
			client.Claims, client.AlwaysSendClientClaims = []*models.ClientClaim{claim("tier", "gold"), claim("zone", "north")}, true
			clients := &changingClient{client: client}
			h := tokenServer(t, func(s *setup) {
				template := *s.client
				template.Claims, template.AlwaysSendClientClaims, template.ClientClaimsPrefix = client.Claims, true, "client_"
				*client = template
				s.config.SetClientStore(clients)
				s.config.SetResourceOwnerValidator(personPassword{})
			})
			_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read offline_access")
			if token := jwtPart(t, body["access_token"], 1); token["client_tier"] != "gold" || token["client_zone"] != "north" {
				t.Fatalf("issued: %v", body)
			}
			tc.change(client)
			code, body := post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
			token := jwtPart(t, body["access_token"], 1)
			if got := fmt.Sprint(token["client_tier"], " ", token["client_zone"], " ", token["client_extra"]); code != 200 || got != tc.want || token["tier"] != nil || token["sub"] != "alice" {
				t.Errorf("refreshed: %d %v", code, token)
			}
		})
	}
}

// changingClient is a store of the host holding one client.
type changingClient struct{ client *models.Client }

func (s *changingClient) FindClientById(context.Context, string) (*models.Client, error) {
	found := *s.client
	return &found, nil
}

func (s *changingClient) FindClientsByAllowedOrigin(context.Context, string) ([]*models.Client, error) {
	return nil, nil
}
