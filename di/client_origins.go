// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"slices"

	storage_models "github.com/gonewx/wicket/storage/models"
)

// clientOrigins is a static client list with the positions of the clients that
// list each origin.
type clientOrigins struct {
	clients  []*storage_models.Client
	byOrigin map[string][]int
}

// staticClientOrigins returns the origins of the static client list. They are
// collected once per list: SetClients always yields the same one, and a
// provider that returns another list is followed.
func (c *ServerConfig) staticClientOrigins() *clientOrigins {
	clients := c.Clients()
	if known := c.clientOrigins.Load(); known != nil && len(known.clients) == len(clients) && (len(clients) == 0 || &known.clients[0] == &clients[0]) {
		return known
	}
	built := &clientOrigins{clients: clients, byOrigin: map[string][]int{}}
	for position, client := range clients {
		if client == nil {
			continue
		}
		for _, origin := range client.AllowedCorsOrigins {
			listed := built.byOrigin[origin]
			// An origin a client lists twice counts once.
			if len(listed) == 0 || listed[len(listed)-1] != position {
				built.byOrigin[origin] = append(listed, position)
			}
		}
	}
	c.clientOrigins.Store(built)
	return built
}

// staticOriginLookup finds the first accepted client of a static list that
// allows an origin, so the work does not grow with the number of clients that
// share one.
type staticOriginLookup struct {
	origins *clientOrigins
	accept  func(context.Context, *storage_models.Client) bool
}

func (l staticOriginLookup) FindClientsByAllowedOrigin(ctx context.Context, origin string) ([]*storage_models.Client, error) {
	for _, position := range l.origins.byOrigin[origin] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Hosts must not change a list or a client in use. If one does, a
		// position that no longer fits must not allow the origin.
		client := l.origins.clients[position]
		if client != nil && slices.Contains(client.AllowedCorsOrigins, origin) && l.accept(ctx, client) {
			return []*storage_models.Client{client}, nil
		}
	}
	return nil, nil
}
