// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
)

// postForm posts form as it is, repeated parameters included.
func postForm(h http.Handler, path string, form url.Values) (int, map[string]any) {
	r := httptest.NewRequest("POST", "https://issuer.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}

type activeCallers struct{ seen []string }

func (*activeCallers) GetProfileData(*models_contexts.ProfileDataRequestContext) {}
func (p *activeCallers) IsActive(c *models_contexts.IsActiveContext) {
	p.seen = append(p.seen, c.Caller)
	c.IsActive = true
}

func codeServer(t *testing.T, configure func(*setup)) (http.Handler, func(string)) {
	t.Helper()
	var root *di.Root
	h := tokenServer(t, func(s *setup) {
		root = s.root
		_ = s.client.SetAllowedGrantTypes([]string{"authorization_code", "client_credentials", "password", wicket.GrantTypeDeviceCode, wicket.GrantTypeBackchannelAuthentication})
		s.client.RedirectUris = []string{"https://app.example/cb"}
		s.client.RequirePkce = false
		s.config.SetResourceOwnerValidator(passwords{})
		s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{})
		if configure != nil {
			configure(s)
		}
	})
	return h, func(code string) {
		inScope(t, root, func(codes storage.AuthorizationCodeStore) error {
			return codes.StoreAuthorizationCode(context.Background(), code, &models.AuthorizationCode{
				CreationTime: time.Now(), Lifetime: 300, ClientId: "app", Subject: person(""), IsOpenId: true,
				RequestedScopes: []string{"openid", "api.read"}, RedirectUri: "https://app.example/cb", SessionId: "session",
			})
		})
	}
}

func TestTokenRequestRefusesRepeatedParameters(t *testing.T) {
	h, _ := codeServer(t, nil)
	valid := url.Values{"client_id": {"app"}, "client_secret": {"secret"}, "grant_type": {"client_credentials"}, "scope": {"api.read"}}
	for _, name := range []string{"client_id", "client_secret", "grant_type", "scope", "code", "refresh_token", "redirect_uri", "code_verifier", "username", "password", "device_code", "auth_req_id", "client_assertion", "client_assertion_type"} {
		form := url.Values{}
		for key, list := range valid {
			form[key] = slices.Clone(list)
		}
		value := form.Get(name)
		form[name] = []string{value, value}
		if code, body := postForm(h, "/connect/token", form); code != 400 || body["error"] != "invalid_request" {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
	// So is one that comes a second time without a value.
	empty := url.Values{"client_id": {"app"}, "client_secret": {"secret"}, "grant_type": {"client_credentials"}, "scope": {"api.read", ""}}
	if code, body := postForm(h, "/connect/token", empty); code != 400 || body["error"] != "invalid_request" {
		t.Errorf("empty scope: %d %v", code, body)
	}
	// The client is not authenticated for such a request, and the answer names
	// the parameter but not its values.
	wrong := url.Values{"client_id": {"app"}, "client_secret": {"wrong", "guess"}, "grant_type": {"client_credentials"}}
	if code, body := postForm(h, "/connect/token", wrong); code != 400 || body["error"] != "invalid_request" || body["error_description"] != "client_secret must not be repeated" {
		t.Errorf("wrong secret: %d %v", code, body)
	}
	// A parameter the server does not know is ignored, however often it comes.
	valid["vendor_hint"] = []string{"a", "b"}
	if code, body := postForm(h, "/connect/token", valid); code != 200 {
		t.Errorf("unknown parameter: %d %v", code, body)
	}
	valid["resource"] = []string{"https://a.example", "https://b.example"}
	if code, body := postForm(h, "/connect/token", valid); code != 400 || body["error"] != "invalid_target" {
		t.Errorf("resource: %d %v", code, body)
	}
}

func TestTokenRequestMissingParameters(t *testing.T) {
	h, storeCode := codeServer(t, nil)
	for name, form := range map[string][]string{
		"grant_type":    {},
		"code":          {"grant_type", "authorization_code", "redirect_uri", "https://app.example/cb"},
		"username":      {"grant_type", "password", "password", "b", "scope", "api.read"},
		"password":      {"grant_type", "password", "username", "a", "scope", "api.read"},
		"refresh_token": {"grant_type", "refresh_token"},
		"device_code":   {"grant_type", wicket.GrantTypeDeviceCode},
		"auth_req_id":   {"grant_type", wicket.GrantTypeBackchannelAuthentication},
	} {
		if code, body := post(h, "/connect/token", form...); code != 400 || body["error"] != "invalid_request" {
			t.Errorf("without %s: %d %v", name, code, body)
		}
	}

	storeCode("the-code")
	if code, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code"); code != 400 || body["error"] != "invalid_request" {
		t.Errorf("without redirect_uri: %d %v", code, body)
	}
	// The code was not spent.
	if code, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb"); code != 200 {
		t.Errorf("corrected request: %d %v", code, body)
	}

	// The client is authenticated first.
	if code, body := post(h, "/connect/token", "client_secret", "wrong"); code != 400 || body["error"] != "invalid_client" {
		t.Errorf("wrong secret: %d %v", code, body)
	}
	if code, body := post(h, "/connect/token", "grant_type", "unknown"); code != 400 || body["error"] != "unsupported_grant_type" {
		t.Errorf("unknown grant type: %d %v", code, body)
	}
}

func TestCodeRedemptionNamesItsCaller(t *testing.T) {
	profile := &activeCallers{}
	h, storeCode := codeServer(t, func(s *setup) { s.config.SetProfileProvider(func() services.ProfileService { return profile }) })
	storeCode("the-code")
	if code, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb"); code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	if !slices.Contains(profile.seen, wicket.ProfileIsActiveCallersAuthorizationCodeValidation) || slices.Contains(profile.seen, wicket.ProfileIsActiveCallersAccessTokenValidation) {
		t.Errorf("callers: %v", profile.seen)
	}
}

// TestTokenRequestParametersInTheUrl keeps the parameters of a host readable
// and refuses those the endpoint knows.
func TestTokenRequestParametersInTheUrl(t *testing.T) {
	var raw url.Values
	h, _ := codeServer(t, func(s *setup) {
		s.config.SetCustomTokenRequestValidator(tokenRequests(func(c *validators_contexts.CustomTokenRequestValidationContext) error {
			raw = c.Result.ValidatedRequest.Raw
			return nil
		}))
	})
	valid := url.Values{"client_id": {"app"}, "client_secret": {"secret"}, "grant_type": {"client_credentials"}, "scope": {"api.read"}}
	if code, body := postForm(h, "/connect/token?tenant=acme", valid); code != 200 || !slices.Equal(raw["tenant"], []string{"acme"}) {
		t.Errorf("unknown parameter: %d %v, validator read %v", code, body, raw["tenant"])
	}
	valid.Set("tenant", "body")
	if code, body := postForm(h, "/connect/token?tenant=url", valid); code != 200 || !slices.Equal(raw["tenant"], []string{"body", "url"}) || raw.Get("tenant") != "body" {
		t.Errorf("unknown parameter in both: %d %v, validator read %v", code, body, raw["tenant"])
	}
	raw = nil
	for _, name := range []string{"scope", "resource"} {
		if code, body := postForm(h, "/connect/token?"+name+"=api.read", valid); code != 400 || body["error"] != "invalid_request" || raw != nil {
			t.Errorf("%s: %d %v, validator read %v", name, code, body, raw)
		}
	}
	// The URL is looked at before repetitions are counted.
	valid["scope"] = []string{"api.read", "api.read"}
	if code, body := postForm(h, "/connect/token?scope=api.read", valid); code != 400 || body["error_description"] != "scope must be sent in the request body" {
		t.Errorf("scope in both, repeated: %d %v", code, body)
	}
}
