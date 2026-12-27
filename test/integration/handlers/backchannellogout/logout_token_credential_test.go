// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// renewingStore holds another key id each time it is read.
type renewingStore struct {
	mu    sync.Mutex
	reads int
	key   any
	alg   string
}

func (s *renewingStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return tokens.NewSigningCredentials(s.key, tokens.WithAlgorithm(s.alg), tokens.WithKid(fmt.Sprintf("key-%d", s.reads)))
}

// Logout tokens are delivered apart from the request that started them, so
// each is signed with the credential the store holds at that time.
func TestEveryLogoutTokenIsSignedWithTheCurrentCredential(t *testing.T) {
	first, second := newRelyingParty(t, http.StatusOK), newRelyingParty(t, http.StatusOK)
	pipeline := newSessionPipeline(t, relyingPartyClient("first", first), relyingPartyClient("second", second))
	developer, err := pipeline.SigningCredentialStores[0].GetSigningCredentials(t.Context())
	require.NoError(t, err)
	pipeline.SigningCredentialStores = []storage.SigningCredentialStore{&renewingStore{key: developer.Key, alg: developer.Algorithm}}
	seedSession(t, pipeline, "session-1", "bob", "first", "second")

	loadCallback(t, pipeline, publishLogoutContext(t, pipeline, now(pipeline), "session-1", "first", "second"))

	require.Len(t, first.received(), 1)
	require.Len(t, second.received(), 1)
	kids := map[string]bool{}
	for _, token := range append(first.received(), second.received()...) {
		message, err := jws.Parse([]byte(token))
		require.NoError(t, err)
		kid, _ := message.Signatures()[0].ProtectedHeaders().KeyID()
		kids[kid] = true
	}
	require.Len(t, kids, 2, "both logout tokens are signed with the same credential")
}
