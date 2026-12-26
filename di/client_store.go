// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	services_memory "github.com/gonewx/wicket/services/memory"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
)

// clientStoreSource returns the client store every read path is built on: the
// host-injected store when there is one, otherwise the store of the static
// client list. The caller wraps it in the validating decorator.
func clientStoreSource(cfg *ServerConfig) storage.ClientStore {
	if injected := cfg.ClientStore(); injected != nil {
		return injected
	}
	return staticClientStore(cfg)
}

// staticClients is a static client list with the position of each client.
type staticClients struct {
	clients []*storage_models.Client
	byId    map[string]int
}

// staticClientStore returns the store of the static client list. It is built
// once per list, like the origins in client_origins.go, and never changes
// afterwards, so a request that holds one keeps seeing that list. It panics,
// every time it is asked, for a list with a client without an id or with two
// clients of the same id.
func staticClientStore(cfg *ServerConfig) *staticClients {
	clients := cfg.Clients()
	if known := cfg.staticClients.Load(); known != nil && sameClientList(known.clients, clients) {
		return known
	}
	built := &staticClients{clients: clients, byId: make(map[string]int, len(clients))}
	for position, client := range clients {
		if client == nil {
			continue
		}
		if client.ClientId == "" {
			panic("static client list: client id is required")
		}
		if _, exists := built.byId[client.ClientId]; exists {
			panic(fmt.Sprintf("static client list: duplicate client id %q", client.ClientId))
		}
		built.byId[client.ClientId] = position
	}
	cfg.staticClients.Store(built)
	return built
}

// sameClientList reports whether both are the same slice, not whether they
// hold the same clients.
func sameClientList(a, b []*storage_models.Client) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// FindClientById returns a copy of the client for the caller alone.
func (s *staticClients) FindClientById(_ context.Context, id string) (*storage_models.Client, error) {
	position, ok := s.byId[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	// Hosts must not change a list in use. If one does, a client that is no
	// longer at its position must not be served.
	client := s.clients[position]
	if client == nil || client.ClientId != id {
		return nil, storage.ErrNotFound
	}
	return clientForRequest(client), nil
}

// clientForRequest copies client so that a request can set its fields and
// append to its lists without other requests, which are served from the same
// registered client, noticing: a list has no spare capacity in the copy, so
// appending moves it. What the lists, Properties and pointers refer to is
// still shared and must not be written to.
func clientForRequest(client *storage_models.Client) *storage_models.Client {
	copied := *client
	copied.ClientSecrets = slices.Clip(client.ClientSecrets)
	copied.RedirectUris = slices.Clip(client.RedirectUris)
	copied.PostLogoutRedirectUris = slices.Clip(client.PostLogoutRedirectUris)
	copied.AllowedScopes = slices.Clip(client.AllowedScopes)
	copied.AllowedIdentityTokenSigningAlgorithms = slices.Clip(client.AllowedIdentityTokenSigningAlgorithms)
	copied.TokenEndpointAuthSigningAlgorithms = slices.Clip(client.TokenEndpointAuthSigningAlgorithms)
	copied.IdentityProviderRestrictions = slices.Clip(client.IdentityProviderRestrictions)
	copied.Claims = slices.Clip(client.Claims)
	copied.AllowedCorsOrigins = slices.Clip(client.AllowedCorsOrigins)
	return &copied
}

// newCorsPolicyService builds the CORS policy over the same client data the
// client store serves. A client matching the origin counts only when it is
// enabled and its configuration passes validation.
func newCorsPolicyService(cfg *ServerConfig, validator validators.ClientConfigurationValidator, logger *slog.Logger) *services_memory.MemoryCorsPolicyService {
	accept := func(_ context.Context, client *storage_models.Client) bool {
		if !client.Enabled {
			return false
		}
		validation := validators_contexts.NewClientConfigurationValidationContext(client)
		validator.Validate(validation)
		return validation.IsValid
	}
	injected := cfg.ClientStore()
	if injected == nil {
		return services_memory.NewMemoryCorsPolicyService(logger, staticOriginLookup{cfg.staticClientOrigins(), accept}, nil)
	}
	lookup, ok := injected.(storage.ClientOriginLookup)
	if !ok {
		// Freeze rejects such a store; this guards an unfrozen configuration.
		panic(fmt.Sprintf("client store injected by host (%T) does not implement storage.ClientOriginLookup", injected))
	}
	return services_memory.NewMemoryCorsPolicyService(logger, lookup, accept)
}
