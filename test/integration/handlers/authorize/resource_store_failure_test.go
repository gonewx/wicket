// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// resourceStoreFailure is the error text of an injected resource store
// failure; neither a validation result nor the server log may carry it: the
// log names the failed lookup and the Go type of the store error (DW-614).
const resourceStoreFailure = "resource store unreachable: injected-resource-detail"

// failingResourceStore is the in-memory resource store whose scope or API
// resource lookups fail.
type failingResourceStore struct {
	*memory.MemoryResourcesStore
	failScopes    bool
	failResources bool
}

var _ storage.ResourceStore = (*failingResourceStore)(nil)

func (s *failingResourceStore) FindResourcesByScope(ctx context.Context, scopes []string) (*storage_models.Resources, error) {
	if s.failScopes {
		return nil, errors.New(resourceStoreFailure)
	}
	return s.MemoryResourcesStore.FindResourcesByScope(ctx, scopes)
}

func (s *failingResourceStore) FindApiResourcesByName(ctx context.Context, names []string) ([]*storage_models.ApiResource, error) {
	if s.failResources {
		return nil, errors.New(resourceStoreFailure)
	}
	return s.MemoryResourcesStore.FindApiResourcesByName(ctx, names)
}

// A resource store failure while the authorize request validator checks the
// requested scopes and resources is a server error with an empty
// description, whose cause reaches the server log only.
func TestAuthorizeResourceStoreFailureIsServerError(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		failScopes    bool
		failResources bool
	}{
		"scope lookup":        {failScopes: true},
		"api resource lookup": {failResources: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			options := config_options.NewWicketOptions()
			options.Endpoints.EnableCheckSessionEndpoint = false
			client := resourceClient(t)
			clientStore, err := memory.NewMemoryClientStore([]*storage_models.Client{client})
			if err != nil {
				t.Fatalf("client store: %v", err)
			}
			store := &failingResourceStore{
				MemoryResourcesStore: resourceStore(t),
				failScopes:           tc.failScopes,
				failResources:        tc.failResources,
			}
			validator := validators_impl.NewAuthorizeRequestValidator(
				logger,
				options,
				services_impl.NewIssuerNameService(options),
				clientStore,
				nil,
				nil,
				validators_impl.NewStrictRedirectUriValidator(),
				validators_impl.NewResourceValidator(store, validators_impl.NewScopeParser(), logger),
				nil,
				validators_impl.NewCustomAuthorizeRequestValidator(),
			)
			values := url.Values{
				wicket.AuthorizeRequestClientId:     {client.ClientId},
				wicket.AuthorizeRequestRedirectUri:  {client.RedirectUris[0]},
				wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
				wicket.AuthorizeRequestScope:        {"orders.read"},
				wicket.AuthorizeRequestResource:     {resourceOrders},
			}

			result := validator.Validate(context.Background(), values, claimspkg.ClaimsPrincipalAnonymous(), validators.AuthorizeRequestPhaseEntry)
			if !errors.Is(result.Error, wicket.AuthorizeErrorsServerError) {
				t.Fatalf("error = %v (%q), want %v", result.Error, result.Description, wicket.AuthorizeErrorsServerError)
			}
			if result.Description != "" {
				t.Fatalf("description = %q, want empty", result.Description)
			}
			if strings.Contains(result.Error.Error(), resourceStoreFailure) {
				t.Fatalf("error carries the store failure: %v", result.Error)
			}
			record := logs.String()
			if !strings.Contains(record, "level=ERROR") ||
				!strings.Contains(record, "Resource store failed while validating requested resources") ||
				!strings.Contains(record, "errorType=*errors.errorString") ||
				strings.Contains(record, resourceStoreFailure) ||
				!strings.Contains(record, "clientId="+client.ClientId) {
				t.Fatalf("log = %q, want the resource store failure for the client", record)
			}
		})
	}
}
