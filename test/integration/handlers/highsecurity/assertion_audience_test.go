// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/replay"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// countingRegistry counts the registrations a replay registry receives.
type countingRegistry struct {
	replay.Registry
	registers atomic.Int64
}

func (r *countingRegistry) Register(ctx context.Context, key string, expiresAt time.Time) error {
	r.registers.Add(1)
	return r.Registry.Register(ctx, key, expiresAt)
}

// TestHighSecurityProfileRefusesAudienceArrays sends the issuer as a string,
// as the only element of an array and beside another audience.
func TestHighSecurityProfileRefusesAudienceArrays(t *testing.T) {
	t.Parallel()
	const audienceApi = "audience.api"
	for name, tc := range map[string]struct {
		profileOff bool
		declared   bool
		// single and several are the reasons that refuse an array of one and of
		// two elements; an empty one accepts it.
		single, several string
	}{
		"profile on":                    {single: "audience_array", several: "audience_array"},
		"profile off":                   {profileOff: true, several: "audience"},
		"profile off, declared by host": {profileOff: true, declared: true, single: "audience_array", several: "audience_array"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &logBuffer{}
			registry := &countingRegistry{Registry: replay.NewMemoryRegistry()}
			var apiKey *storage_models.Secret
			s := newScene(t, sceneOptions{
				profileOff: tc.profileOff,
				clients: func(assertionKey ecKey) []*storage_models.Client {
					client := compliantClient(fapiClient, assertionKey)
					apiKey = jsonWebKeySecret(t, assertionKey.jwk(), "k1")
					client.AllowedScopes = append(client.AllowedScopes, "api")
					return []*storage_models.Client{client}
				},
				configure: func(p *integration_common.WicketPipeline) {
					scope := storage_models.NewApiScope()
					scope.Name = "api"
					p.ApiScopes = append(p.ApiScopes, scope)
					api := storage_models.NewApiResource()
					api.Name = audienceApi
					api.Scopes = []string{"api"}
					api.ApiSecrets = []*storage_models.Secret{apiKey}
					p.ApiResources = append(p.ApiResources, api)
					cfg := p.Root.ServerConfig()
					cfg.SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
					cfg.SetReplayRegistry(registry)
					cfg.EnablePrivateKeyJwt(clientassertion.Options{RequireStringAudience: tc.declared})
				},
			})

			endpoints := map[string]struct {
				path      string
				principal string
				values    url.Values
				proof     bool
				success   int
			}{
				"token":                {integration_common.TokenEndpoint, fapiClient, url.Values{"grant_type": {wicket.GrantTypeClientCredentials}, "scope": {"api"}}, true, http.StatusOK},
				"pushed authorization": {"/" + wicket.ProtocolRoutePathsPushedAuthorization, fapiClient, authorizationParameters(fapiClient), false, http.StatusCreated},
				"revocation":           {integration_common.RevocationEndpoint, fapiClient, url.Values{"token": {"unknown-token"}}, false, http.StatusOK},
				"introspection":        {integration_common.IntrospectionEndpoint, audienceApi, url.Values{"token": {"unknown-token"}}, false, http.StatusOK},
			}
			for endpoint, e := range endpoints {
				for _, attempt := range []struct {
					name     string
					audience any
					reason   string
				}{
					{"string", s.issuer, ""},
					{"one element", []string{s.issuer}, tc.single},
					{"two elements", []string{s.issuer, "https://other.example"}, tc.several},
				} {
					what := endpoint + ", " + attempt.name
					values := url.Values{}
					for name, value := range e.values {
						values[name] = value
					}
					assertion := s.assertionKey.sign(t,
						map[string]any{"alg": "ES256", "kid": "k1", "typ": "client-authentication+jwt"},
						map[string]any{
							"iss": e.principal, "sub": e.principal, "aud": attempt.audience,
							"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "jti": nextId("assertion"),
						})
					values.Set("client_id", e.principal)
					values.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
					values.Set("client_assertion", assertion)
					var header http.Header
					if e.proof {
						header = http.Header{wicket.DPoPHeaderName: {s.proof()}}
					}
					logged, registered := len(logs.String()), registry.registers.Load()
					r := s.post(e.path, values, header)
					added := logs.String()[logged:]
					if attempt.reason == "" {
						if r.status != e.success {
							t.Errorf("%s: status %d body %v, want %d", what, r.status, r.body, e.success)
						}
						continue
					}
					if r.status == e.success || r.field("error") != "invalid_client" || r.field("error_description") != "" {
						t.Errorf("%s: status %d body %v, want a bare invalid_client", what, r.status, r.body)
					}
					if got := registry.registers.Load(); got != registered {
						t.Errorf("%s: the refused assertion was registered", what)
					}
					if strings.Count(added, "client assertion rejected") != 1 || !strings.Contains(added, "level=WARN msg=\"client assertion rejected\" client_id="+e.principal+" reason="+attempt.reason+" ") {
						t.Errorf("%s: log %s, want one warning with reason %s", what, added, attempt.reason)
					}
					for _, segment := range strings.Split(assertion, ".") {
						if strings.Contains(added, segment) {
							t.Errorf("%s: the log holds a part of the assertion", what)
						}
					}
				}
			}
		})
	}
}
