// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	sessionpkg "github.com/gonewx/wicket/session"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

type countingClientStore struct {
	sessionpkg.Store
	added atomic.Int32
}

func (s *countingClientStore) AddClientID(ctx context.Context, sessionID, clientID string) error {
	s.added.Add(1)
	return s.Store.AddClientID(ctx, sessionID, clientID)
}

// Signing on to a client again within a session does not write the session,
// and the client is still notified when the user signs out.
func TestRepeatedSignOnWritesTheClientOnce(t *testing.T) {
	rp := newRelyingParty(t, http.StatusOK)
	store := &countingClientStore{Store: sessionpkg.NewMemoryStore(nil)}
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Root.ServerConfig().SetSessionStore(store)
	protectMessages(pipeline)
	pipeline.Clients = []*storage_models.Client{relyingPartyClient("rp1", rp)}
	pipeline.IdentityScopes = append(pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipeline.BackChannelLogoutHttpClient = http.DefaultClient
	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)
	pipeline.Options.ServerSideSessions.Enabled = true
	pipeline.Options.ServerSideSessions.CookieSecure = false

	require.NoError(t, pipeline.Login("bob"))
	var idToken string
	for range 4 {
		idToken = issueIdentityToken(t, pipeline, "rp1")
	}
	require.EqualValues(t, 1, store.added.Load(), "the client is written on the first sign-on only")

	_, sid := identityClaims(t, idToken)
	loadCallback(t, pipeline, signOut(t, pipeline, idToken))
	requireLogoutToken(t, pipeline, rp, "rp1", sid)
}
