// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package introspection

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// referenceStoreFailure is the error text of an injected reference token
// store failure; no response may carry it.
const referenceStoreFailure = "reference store unreachable: injected-failure-detail"

const internalServerErrorBody = "Internal Server Error\n"

type referenceStoreUnavailable struct{}

func (referenceStoreUnavailable) Error() string { return referenceStoreFailure }

// faultyReferenceTokenStore is the in-memory reference token store whose
// reads fail while failReads is set.
type faultyReferenceTokenStore struct {
	*storage_impl.ReferenceTokenStore
	failReads atomic.Bool
}

func (s *faultyReferenceTokenStore) GetReferenceToken(ctx context.Context, handle string) (*storage_models.Token, error) {
	if s.failReads.Load() {
		return nil, referenceStoreUnavailable{}
	}
	return s.ReferenceTokenStore.GetReferenceToken(ctx, handle)
}

// newReferenceIntrospectionPipeline issues reference tokens to client1 and
// keeps them in a faultyReferenceTokenStore.
func newReferenceIntrospectionPipeline(t testing.TB) (*integration_common.WicketPipeline, *faultyReferenceTokenStore) {
	store := &faultyReferenceTokenStore{ReferenceTokenStore: storage_impl.NewReferenceTokenStore()}
	pipeline := newIntrospectionPipelineWith(t, func(p *integration_common.WicketPipeline) {
		for _, client := range p.Clients {
			if client.ClientId == "client1" {
				client.AccessTokenType = wicket.AccessTokenTypeReference
			}
		}
		p.ReferenceTokenStore = store
		p.Root.ServerConfig().SetHandleStorage(storage.HandleStorageHashed)
	})
	return pipeline, store
}

func requireFixedServerError(t *testing.T, response *http.Response, body string) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, response.StatusCode, "body: %s", body)
	require.Equal(t, internalServerErrorBody, body)
	require.NotContains(t, body, "injected-failure-detail")
}

func TestIntrospectionReferenceStoreFailureIsServerError(t *testing.T) {
	pipeline, store := newReferenceIntrospectionPipeline(t)
	token := clientCredentialsToken(t, pipeline, "client1", "api1")
	require.NotContains(t, token, ".", "client1 must receive a reference token")

	form := url.Values{"token": {token}}
	response, body := introspect(t, pipeline, "api1", "secret", form)
	require.Equal(t, http.StatusOK, response.StatusCode, "body: %s", body)
	require.Contains(t, body, `"active":true`)

	store.failReads.Store(true)
	response, body = introspect(t, pipeline, "api1", "secret", form)
	requireFixedServerError(t, response, body)

	store.failReads.Store(false)
	response, body = introspect(t, pipeline, "api1", "secret", form)
	require.Equal(t, http.StatusOK, response.StatusCode, "body: %s", body)
	require.Contains(t, body, `"active":true`)
}

func TestIntrospectionUnknownReferenceHandleIsInactive(t *testing.T) {
	pipeline, _ := newReferenceIntrospectionPipeline(t)

	response, body := introspect(t, pipeline, "api1", "secret", url.Values{"token": {"no-such-handle"}})
	require.Equal(t, http.StatusOK, response.StatusCode, "body: %s", body)
	require.JSONEq(t, `{"active":false}`, body)
}

func TestIntrospectionValidationKeySetupErrorIsServerError(t *testing.T) {
	pipeline := newIntrospectionPipeline(t)
	token := clientCredentialsToken(t, pipeline, "client1", "api1")
	require.Equal(t, 2, strings.Count(token, "."), "client1 must receive a JWT")

	bogus, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pipeline.ValidationKeysStores = []storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
		{Key: &bogus.PublicKey, SigningAlgorithm: "bogus-alg"},
	})}

	response, body := introspect(t, pipeline, "api1", "secret", url.Values{"token": {token}})
	requireFixedServerError(t, response, body)
}
