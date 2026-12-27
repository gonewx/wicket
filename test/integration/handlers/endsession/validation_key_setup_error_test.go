// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package endsession

import (
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
)

// A validation key the server cannot assemble is a server-side fault: an end
// session request carrying an id_token_hint gets the fixed 500, not an
// invalid-hint logout prompt.
func TestIdTokenHintValidationKeySetupErrorIsServerError(t *testing.T) {
	a := require.New(t)

	pipeline := newEndSessionPipeline(t)
	a.NoError(pipeline.Login("bob"))
	idToken := issueIdentityToken(t, pipeline, "client1")

	bogus, err := rsa.GenerateKey(rand.Reader, 2048)
	a.NoError(err)
	pipeline.ValidationKeysStores = []storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
		{Key: &bogus.PublicKey, SigningAlgorithm: "bogus-alg"},
	})}

	pipeline.BrowserClient.AllowAutoRedirect = false
	response, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline,
		"id_token_hint="+idToken+"&post_logout_redirect_uri=https://client1/signout-callback"))
	a.NoError(err)
	body, err := io.ReadAll(response.Body)
	a.NoError(err)
	_ = response.Body.Close()

	a.Equal(http.StatusInternalServerError, response.StatusCode, "location %q body %q", response.Header.Get("Location"), body)
	a.Equal("Internal Server Error\n", string(body))
	a.False(pipeline.LogoutWasCalled)
}
