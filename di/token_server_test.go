// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type setup struct {
	root     *di.Root
	config   *di.ServerConfig
	options  *config_options.WicketOptions
	client   *models.Client
	resource *models.ApiResource
	// more are API resources next to resource.
	more []*models.ApiResource
}

func tokenServer(t testing.TB, configure func(*setup)) http.Handler {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	s := &setup{root: root, config: root.ServerConfig(), options: godi.GetRequired[*config_options.WicketOptions](root), client: models.NewClient(), resource: models.NewApiResource()}
	s.options.IssuerUri = "https://issuer.example"
	s.options.UserInteraction.LoginUrl = "/login"
	s.options.KeyManagement.Enabled = true
	s.config.AllowInMemoryFallback()
	s.client.ClientId = "app"
	_ = s.client.SetAllowedGrantTypes([]string{"client_credentials", wicket.GrantTypeBackchannelAuthentication, wicket.GrantTypeDeviceCode, "urn:example:grant", "password"})
	s.client.ClientSecrets = []*models.Secret{{Value: utils.Sha256("secret"), Type: "SharedSecret"}}
	s.client.AllowedScopes = []string{"openid", "api.read", "loose"}
	s.client.AllowOfflineAccess = true
	s.resource.Name = "orders"
	s.resource.Scopes = []string{"api.read"}
	scope := func(name string) *models.ApiScope {
		scope := models.NewApiScope()
		scope.Name = name
		return scope
	}
	s.config.SetApiScopes([]*models.ApiScope{scope("api.read"), scope("loose")})
	s.config.SetIdentityScopes([]*models.IdentityResource{models.IdentityResourcesOpenId()})
	configure(s)
	s.config.SetApiResources(append([]*models.ApiResource{s.resource}, s.more...))
	if s.config.Clients() == nil && s.config.ClientStore() == nil {
		s.config.SetClients([]*models.Client{s.client})
	}
	s.config.Freeze()
	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatal(err)
	}
	return srv.UseWicket()(http.NotFoundHandler())
}

func post(h http.Handler, path string, values ...string) (int, map[string]any) {
	form := url.Values{"client_id": {"app"}, "client_secret": {"secret"}}
	for i := 0; i < len(values); i += 2 {
		form.Set(values[i], values[i+1])
	}
	r := httptest.NewRequest("POST", "https://issuer.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}

func jwtPart(t *testing.T, token any, part int) map[string]any {
	t.Helper()
	text, _ := token.(string)
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[part])
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

type cibaUsers struct {
	check func(*validators_models.BackchannelAuthenticationUserValidationContext) error
}

func (u cibaUsers) Validate(_ context.Context, v *validators_models.BackchannelAuthenticationUserValidationContext) error {
	v.Subject = claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithAuthenticationType("x"), claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice"))}))))
	if u.check != nil {
		return u.check(v)
	}
	return nil
}

func discovery(h http.Handler) map[string]any {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://issuer.example/.well-known/openid-configuration", nil))
	var document map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &document)
	return document
}

type passwords struct{}

func (passwords) Validate(ctx *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	ctx.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(user("alice")))
	return nil
}

func user(sub string) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithAuthenticationType("x"), claims.WithClaims([]*claims.Claim{
		claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue(sub)),
		claims.NewClaim(claims.WithClaimType("role"), claims.WithClaimValue("reader")),
	}))))
}
