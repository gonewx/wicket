// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type unreachableClientsError struct{}

func (unreachableClientsError) Error() string { return "dial 10.0.0.7: password secret" }

// countedClients answers the first reads and fails from then on.
type countedClients struct {
	storage.ClientStore
	reads int
	err   error
}

func (s *countedClients) FindClientById(ctx context.Context, id string) (*storage_models.Client, error) {
	if s.reads == 0 {
		return nil, s.err
	}
	s.reads--
	return s.ClientStore.FindClientById(ctx, id)
}

func TestClientLoadFailureKeepsItsCause(t *testing.T) {
	for _, grantType := range openIdGrantTypes {
		// The second read precedes the identity token; the CIBA grant has none.
		for reads := range 2 {
			if reads == 1 && grantType == wicket.GrantTypeBackchannelAuthentication {
				continue
			}
			f := newOrderFixture(t, grantType)
			f.generator.clients = &countedClients{ClientStore: f.generator.clients, reads: reads, err: unreachableClientsError{}}
			_, err := f.handle()
			var cause unreachableClientsError
			if !errors.As(err, &cause) || !strings.Contains(err.Error(), "unreachableClientsError") || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s after %d reads: %v", grantType, reads, err)
			}

			f = newOrderFixture(t, grantType)
			f.generator.clients = &countedClients{ClientStore: f.generator.clients, reads: reads, err: storage.ErrNotFound}
			if _, err := f.handle(); err == nil || err.Error() != "Client does not exist anymore." {
				t.Errorf("%s after %d reads, client gone: %v", grantType, reads, err)
			}
		}
	}
}
