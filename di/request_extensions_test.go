// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type tokenRequests func(*validators_contexts.CustomTokenRequestValidationContext) error

func (f tokenRequests) Validate(c *validators_contexts.CustomTokenRequestValidationContext) error {
	return f(c)
}

func TestCustomTokenRequestValidator(t *testing.T) {
	for name, tc := range map[string]struct {
		validate tokenRequests
		code     int
		err      any
	}{
		"accepts": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.CustomResponse = map[string]any{"tenant": "a", "access_token": "forged", "token_type": "forged", "expires_in": "forged", "scope": "forged", "refresh_token": "forged", "id_token": "forged", "error": "invalid_grant", "error_description": "x", "error_uri": "x"}
			return nil
		}, 200, nil},
		"sets an error": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.Error, c.Result.CustomResponse = wicket.TokenErrorsInvalidGrant, map[string]any{"tenant": "a", "error": "forged"}
			return nil
		}, 400, "invalid_grant"},
		"returns an error of the protocol": {func(*validators_contexts.CustomTokenRequestValidationContext) error {
			return fmt.Errorf("no: %w", wicket.TokenErrorsInvalidScope)
		}, 400, "invalid_scope"},
		"returns another error": {func(*validators_contexts.CustomTokenRequestValidationContext) error {
			return errors.New("secret detail")
		}, 400, "invalid_request"},
		"replaces the result by an empty one and fails": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result = &validators_models.TokenRequestValidationResult{}
			return wicket.TokenErrorsAccessDenied
		}, 400, "access_denied"},
		"replaces the result by an empty one": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result = &validators_models.TokenRequestValidationResult{}
			return nil
		}, 400, "invalid_request"},
		"replaces the result by a refusal": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result = validators_models.NewTokenRequestValidationResult(nil, validators_models.WithTokenRequestValidationResultError(wicket.TokenErrorsInvalidScope))
			return nil
		}, 400, "invalid_scope"},
		"drops the result": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result = nil
			return nil
		}, 400, "invalid_request"},
		"clears the members of the result": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.ValidationResult, c.Result.ValidatedRequest = nil, nil
			return nil
		}, 400, "invalid_request"},
		"clears the request": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.ValidatedRequest = nil
			return nil
		}, 200, nil},
		"clears the request and fails": {func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.ValidatedRequest = nil
			return wicket.TokenErrorsExpiredToken
		}, 400, "expired_token"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
				s.config.SetCustomTokenRequestValidator(tc.validate)
			})
			code, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
			if code != tc.code || body["error"] != tc.err || (body["access_token"] != nil) != (tc.code == 200) || body["access_token"] == "forged" || body["refresh_token"] != nil || body["id_token"] != nil || code == 200 && (body["error_description"] != nil || body["error_uri"] != nil) {
				t.Errorf("%d %v", code, body)
			}
			if strings.Contains(name, "accepts") || strings.Contains(name, "sets") {
				if body["tenant"] != "a" {
					t.Errorf("no custom entry: %v", body)
				}
			}
			if code == 200 && (body["token_type"] != "Bearer" || body["scope"] != "api.read" || body["expires_in"] == "forged") {
				t.Errorf("a custom entry replaces a standard one: %v", body)
			}
			if strings.Contains(logs.String(), "secret detail") {
				t.Error("the text of the error is logged")
			}
		})
	}
}

type authorizeRequests func() error

func (f authorizeRequests) Validate(*validators_contexts.CustomAuthorizeRequestValidationContext) error {
	return f()
}

func TestCustomAuthorizeRequestValidator(t *testing.T) {
	// An error the client is not told is shown by the error page.
	for want, err := range map[string]error{
		"/login":                  nil,
		"error=access_denied":     fmt.Errorf("no: %w", wicket.AuthorizeErrorsAccessDenied),
		"\"invalid_request_uri\"": wicket.AuthorizeErrorsInvalidRequestUri,
		"\"invalid_request\"":     errors.New("secret detail"),
	} {
		logs := &bytes.Buffer{}
		h := tokenServer(t, func(s *setup) {
			s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
			_ = s.client.SetAllowedGrantTypes([]string{"authorization_code"})
			s.client.RedirectUris = []string{"https://app.example/cb"}
			s.config.SetCustomAuthorizeRequestValidator(authorizeRequests(func() error { return err }))
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", authorizeUrl, nil))
		location := w.Header().Get("Location")
		if target, _ := url.Parse(location); target.Query().Has("errorId") {
			message, err := base64.URLEncoding.DecodeString(target.Query().Get("errorId"))
			if err == nil {
				message, err = base64.RawURLEncoding.DecodeString(string(message))
			}
			if err != nil {
				t.Fatalf("error page message: %v", err)
			}
			location += string(message)
		}
		if !strings.Contains(location, want) || err != nil && strings.Contains(location, "/login") || strings.Contains(location+w.Body.String()+logs.String(), "secret detail") {
			t.Errorf("want %s: %d %s", want, w.Code, location)
		}
	}
}

const authorizeUrl = "https://issuer.example/connect/authorize?client_id=app&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"

// The validator is asked again when the user comes back from the login page,
// and can refuse the request then.
func TestCustomAuthorizeRequestValidatorAfterLogin(t *testing.T) {
	calls := 0
	h := tokenServer(t, func(s *setup) {
		_ = s.client.SetAllowedGrantTypes([]string{"authorization_code"})
		s.client.RedirectUris = []string{"https://app.example/cb"}
		s.config.SetCustomAuthorizeRequestValidator(authorizeRequests(func() error {
			if calls++; calls > 1 {
				return wicket.AuthorizeErrorsAccessDenied
			}
			return nil
		}))
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", authorizeUrl, nil))
	login, err := url.Parse(w.Header().Get("Location"))
	if err != nil || login.Path != "/login" || calls != 1 {
		t.Fatalf("%d calls, sent to %v, %v", calls, login, err)
	}
	var back string
	for _, values := range login.Query() {
		if strings.Contains(values[0], "/connect/authorize/callback") {
			back = values[0]
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://issuer.example"+strings.TrimPrefix(back, "https://issuer.example"), nil))
	if location := w.Header().Get("Location"); calls != 2 || !strings.HasPrefix(location, "https://app.example/cb") || !strings.Contains(location, "error=access_denied") {
		t.Errorf("%d calls, back at %q: %d %s", calls, back, w.Code, location)
	}
}

type tokenChecks struct{ refuse, drop, clear bool }

func (c tokenChecks) ValidateAccessToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if c.drop {
		return nil
	}
	if c.clear {
		return &validators_models.TokenValidationResult{}
	}
	if c.refuse {
		r.Error = wicket.ProtectedResourceErrorsInvalidToken
	}
	return r
}

func (c tokenChecks) ValidateIdentityToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	return c.ValidateAccessToken(r)
}

func TestCustomTokenValidator(t *testing.T) {
	for _, tc := range []struct {
		checks tokenChecks
		code   int
	}{{tokenChecks{}, 200}, {tokenChecks{refuse: true}, 401}, {tokenChecks{drop: true}, 401}, {tokenChecks{clear: true}, 401}} {
		h := tokenServer(t, func(s *setup) {
			s.config.SetCustomTokenValidator(tc.checks)
			s.config.SetResourceOwnerValidator(passwords{})
		})
		_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "openid")
		r := httptest.NewRequest("GET", "https://issuer.example/connect/userinfo", nil)
		r.Header.Set("Authorization", fmt.Sprint("Bearer ", body["access_token"]))
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != tc.code {
			t.Errorf("%+v: %d %s", tc.checks, w.Code, w.Body)
		}
	}
}

// An identity token the validator refuses is no id_token_hint.
func TestCustomTokenValidatorRefusesIdTokenHint(t *testing.T) {
	for _, tc := range []struct {
		checks tokenChecks
		want   string
	}{{tokenChecks{}, "/login"}, {tokenChecks{refuse: true}, "error=login_required"}, {tokenChecks{drop: true}, "error=login_required"}} {
		var root *di.Root
		h := tokenServer(t, func(s *setup) {
			root = s.root
			_ = s.client.SetAllowedGrantTypes([]string{"authorization_code", wicket.GrantTypeBackchannelAuthentication})
			s.client.RedirectUris = []string{"https://app.example/cb"}
			s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{})
			s.config.SetCustomTokenValidator(tc.checks)
		})
		_, body := post(h, "/connect/ciba", "scope", "openid", "login_hint", "alice")
		id := fmt.Sprint(body["auth_req_id"])
		if err := root.NewBackchannelAuthenticationDecisionService().Approve(context.Background(), id, nil, []string{"openid"}); err != nil {
			t.Fatal(err)
		}
		_, body = post(h, "/connect/token", "grant_type", wicket.GrantTypeBackchannelAuthentication, "auth_req_id", id)
		hint, _ := body["id_token"].(string)
		if hint == "" {
			t.Fatalf("no identity token: %v", body)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", authorizeUrl+"&id_token_hint="+hint, nil))
		if location := w.Header().Get("Location"); !strings.Contains(location, tc.want) {
			t.Errorf("%+v: %d %s", tc.checks, w.Code, location)
		}
	}
}

type exampleGrant struct{ name string }

func (g exampleGrant) GrantType() string { return g.name }

func (g exampleGrant) Validate(c *validators_contexts.ExtensionGrantValidationContext) error {
	switch c.Request.Raw.Get("assertion") {
	case "alice":
		c.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(user("alice")))
	case "fail":
		return errors.New("down")
	}
	return nil
}

func TestExtensionGrantValidators(t *testing.T) {
	h := tokenServer(t, func(s *setup) {
		s.config.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{exampleGrant{"urn:example:grant"}, exampleGrant{"urn:example:other"}})
	})
	for assertion, want := range map[string]any{"alice": nil, "fail": "invalid_grant", "": "invalid_grant"} {
		code, body := post(h, "/connect/token", "grant_type", "urn:example:grant", "scope", "api.read", "assertion", assertion)
		if body["error"] != want || (code == 200) != (want == nil) {
			t.Errorf("%q: %d %v", assertion, code, body)
		}
	}
	if _, body := post(h, "/connect/token", "grant_type", "urn:example:other", "scope", "api.read", "assertion", "alice"); body["error"] != "unsupported_grant_type" {
		t.Errorf("grant the client may not use: %v", body)
	}
	if grants, _ := discovery(h)["grant_types_supported"].([]any); !slices.Contains(grants, any("urn:example:grant")) || !slices.Contains(grants, any("urn:example:other")) {
		t.Errorf("discovery: %v", grants)
	}
	refused := map[string]func(*di.ServerConfig){
		"nil validator": func(c *di.ServerConfig) {
			c.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{nil})
		},
		"twice": func(c *di.ServerConfig) {
			c.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{exampleGrant{"a"}, exampleGrant{"a"}})
		},
		"nil generator": func(c *di.ServerConfig) { c.SetUserCodeGenerators([]services.UserCodeGenerator{nil}) },
	}
	for _, name := range []string{
		"", "authorization_code", "client_credentials", "refresh_token", "password", "implicit", "hybrid",
		wicket.GrantTypeDeviceCode, wicket.GrantTypeBackchannelAuthentication,
	} {
		refused[fmt.Sprintf("grant type %q", name)] = func(c *di.ServerConfig) {
			c.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{exampleGrant{name}})
		}
	}
	for name, set := range refused {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s accepted", name)
				}
			}()
			set(di.NewServerConfig())
		}()
	}
}

type fixedCode struct{ kind, code string }

func (g fixedCode) Generate() string { return g.code }

func (g fixedCode) GetUserCodeType() string { return g.kind }

func (g fixedCode) GetRetryLimit() int { return 1 }

func TestUserCodeGenerators(t *testing.T) {
	for kind, want := range map[string]string{"letters": "BCDFGHJK", "digits": "777", "": "", "unknown": ""} {
		h := tokenServer(t, func(s *setup) {
			s.client.UserCodeType = kind
			s.config.SetUserCodeGenerators([]services.UserCodeGenerator{fixedCode{"digits", "777"}, fixedCode{"letters", "BCDFGHJK"}})
		})
		code, body := post(h, "/connect/deviceauthorization", "scope", "api.read")
		got := fmt.Sprint(body["user_code"])
		if code != 200 || want != "" && got != want || want == "" && len(got) != 9 {
			t.Errorf("%q: %d %v", kind, code, body)
		}
	}
}

func TestExtensionsServeConcurrentRequests(t *testing.T) {
	h := tokenServer(t, func(s *setup) {
		s.config.SetCustomTokenRequestValidator(tokenRequests(func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			c.Result.CustomResponse = map[string]any{"scope_seen": c.Result.ValidatedRequest.Raw.Get("scope")}
			return nil
		}))
		s.config.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{exampleGrant{"urn:example:grant"}})
	})
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			scope := []string{"api.read", "loose"}[i%2]
			if code, body := post(h, "/connect/token", "grant_type", "urn:example:grant", "assertion", "alice", "scope", scope); code != 200 || body["scope_seen"] != scope {
				t.Errorf("%d %v", code, body)
			}
		})
	}
	wg.Wait()
}
