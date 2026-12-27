// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// countedClients holds one client and counts the lookups.
type countedClients struct {
	client  *models.Client
	lookups atomic.Int64
}

func (c *countedClients) FindClientById(_ context.Context, id string) (*models.Client, error) {
	c.lookups.Add(1)
	if id != c.client.ClientId {
		return nil, storage.ErrNotFound
	}
	return c.client, nil
}

func (c *countedClients) FindClientsByAllowedOrigin(context.Context, string) ([]*models.Client, error) {
	return nil, nil
}

func TestOverlongClientIdDoesNotReachTheClientStore(t *testing.T) {
	for name, enabled := range map[string]bool{"mutual TLS": true, "without mutual TLS": false} {
		t.Run(name, func(t *testing.T) {
			var clients *countedClients
			h := tokenServer(t, func(s *setup) {
				s.client.ClientId = strings.Repeat("a", 100)
				clients = &countedClients{client: s.client}
				s.config.SetClientStore(clients)
				if enabled {
					s.options.MutualTls.Enabled = true
					s.config.EnableClientCertificateAuthentication(clientcert.Options{})
				}
			})
			form := func(length int) url.Values {
				return url.Values{"client_id": {strings.Repeat("a", length)}, "client_secret": {"secret"}, "grant_type": {"client_credentials"}, "scope": {"api.read"}, "token": {"t"}}
			}
			if code, body := postForm(h, "/connect/token", form(100)); code != 200 {
				t.Fatalf("at the limit: %d %v", code, body)
			}
			clients.lookups.Store(0)
			for _, path := range []string{"/connect/token", "/connect/revocation", "/connect/deviceauthorization", "/connect/ciba"} {
				if code, body := postForm(h, path, form(101)); code != 400 || body["error"] != "invalid_client" && body["error"] != "invalid_request" {
					t.Errorf("%s: %d %v", path, code, body)
				}
			}
			if got := clients.lookups.Load(); got != 0 {
				t.Errorf("%d lookups for overlong client ids", got)
			}
		})
	}
}
