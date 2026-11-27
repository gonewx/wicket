// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package token

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// resourceStoreFailureText is the error text of an injected resource store
// failure; no response may carry it, the server log must.
const resourceStoreFailureText = "resource store unreachable: injected-token-detail"

const resourceStoreFailureLog = "Resource store failed while validating requested resources"

// failingResourceStore is a resource store whose lookups all fail with err.
type failingResourceStore struct {
	storage.ResourceStore
	err error
}

func (s failingResourceStore) FindResourcesByScope(context.Context, []string) (*storage_models.Resources, error) {
	return nil, s.err
}

func (s failingResourceStore) FindApiResourcesByName(context.Context, []string) ([]*storage_models.ApiResource, error) {
	return nil, s.err
}

func (s failingResourceStore) FindApiScopesByName(context.Context, []string) ([]*storage_models.ApiScope, error) {
	return nil, s.err
}

func (s failingResourceStore) FindIdentityResourcesByScope(context.Context, []string) ([]*storage_models.IdentityResource, error) {
	return nil, s.err
}

// failingResourceRouter routes the token endpoint to the token handler the
// container would build for the request scope, with a failing resource store
// both for the validator's own lookups and under its resource validator.
type failingResourceRouter struct{ err error }

func (f failingResourceRouter) Find(r *http.Request) (hosting.EndpointHandler, error) {
	if r.URL.Path != integration_common.TokenEndpoint {
		return nil, nil
	}
	scope := hosting.ScopeFrom(r.Context())
	logger := godi.GetRequired[*slog.Logger](scope)
	validator, ok := godi.GetRequired[validators.TokenRequestValidator](scope).(*validators_impl.TokenRequestValidator)
	if !ok {
		return nil, errors.New("unexpected token request validator")
	}
	store := failingResourceStore{ResourceStore: godi.GetRequired[storage.ResourceStore](scope), err: f.err}
	validator.ResourceStore = store
	validator.ResourceValidator = validators_impl.NewResourceValidator(
		store,
		validators_impl.NewScopeParser(),
		logger,
	)
	return handlers.NewTokenHandler(
		godi.GetRequired[validators.ClientSecretValidator](scope),
		validator,
		godi.GetRequired[responses.TokenResponseGenerator](scope),
		logger,
	), nil
}

// A resource store failure while the token request validator checks the
// requested scopes and resources, or looks up the default scopes of a request
// without a scope parameter, is answered with the fixed 500 of the
// hosting middleware; its text reaches neither the response nor the server
// log, which names only its Go type.
func TestTokenResourceStoreFailureIsServerError(t *testing.T) {
	t.Parallel()

	plain := errors.New(resourceStoreFailureText)
	withoutScope := func(*testing.T, *integration_common.WicketPipeline) url.Values {
		return url.Values{"grant_type": {wicket.GrantTypeClientCredentials}}
	}
	tests := map[string]struct {
		err  error
		form func(t *testing.T, p *integration_common.WicketPipeline) url.Values
	}{
		"client_credentials": {err: plain, form: func(*testing.T, *integration_common.WicketPipeline) url.Values {
			return url.Values{
				"grant_type": {wicket.GrantTypeClientCredentials},
				"scope":      {scope_name},
			}
		}},
		"client_credentials without scope": {err: plain, form: withoutScope},
		// A ResourceValidator call would answer these sentinels with a 400.
		"client_credentials without scope, bare sentinel":    {err: wicket.TokenErrorsInvalidScope, form: withoutScope},
		"client_credentials without scope, wrapped sentinel": {err: fmt.Errorf("%s: %w", resourceStoreFailureText, wicket.TokenErrorsInvalidScope), form: withoutScope},
		"authorization_code": {err: plain, form: func(t *testing.T, p *integration_common.WicketPipeline) url.Values {
			code := storage_models.NewAuthorizationCode()
			code.ClientId = client_id
			code.CreationTime = time.Now()
			code.Lifetime = 300
			code.RedirectUri = "https://client.example.com/cb"
			code.RequestedScopes = []string{scope_name}
			if err := godi.GetRequired[storage.AuthorizationCodeStore](p.Root).StoreAuthorizationCode(context.Background(), "resource-store-code", code); err != nil {
				t.Fatalf("store authorization code: %v", err)
			}
			return url.Values{
				"grant_type":   {wicket.GrantTypeAuthorizationCode},
				"code":         {"resource-store-code"},
				"redirect_uri": {code.RedirectUri},
			}
		}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := newTokenPipeline()
			t.Cleanup(p.TestServer.Close)
			client := p.Clients[0]
			if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeClientCredentials, wicket.GrantTypeAuthorizationCode}); err != nil {
				t.Fatalf("set grant types: %v", err)
			}
			client.RedirectUris = []string{"https://client.example.com/cb"}
			client.RequirePkce = false

			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			p.Root.ServerConfig().SetLogger(logger)
			server := httptest.NewServer(hosting.ScopeMiddleware(p.Root)(hosting.NewMiddleware(logger, failingResourceRouter{err: tc.err}).Use(http.NotFoundHandler())))
			t.Cleanup(server.Close)

			values := tc.form(t, p)
			values.Set("client_id", client_id)
			values.Set("client_secret", client_secret)
			response, err := server.Client().PostForm(server.URL+integration_common.TokenEndpoint, values)
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if response.StatusCode != http.StatusInternalServerError || string(body) != "Internal Server Error\n" {
				t.Fatalf("response = %d %q, want the fixed 500", response.StatusCode, body)
			}
			if strings.Contains(string(body), tc.err.Error()) {
				t.Fatalf("response carries the store failure: %q", body)
			}
			record := logs.String()
			// DW-614: the record names the Go type of the store error
			// only, and its text reaches neither the response nor the log.
			if !strings.Contains(record, "level=ERROR msg=\""+resourceStoreFailureLog+"\" clientId="+client_id+" errorType="+fmt.Sprintf("%T", tc.err)) ||
				strings.Contains(record, resourceStoreFailureText) {
				t.Fatalf("log = %q, want the resource store failure for the client", record)
			}
		})
	}
}
