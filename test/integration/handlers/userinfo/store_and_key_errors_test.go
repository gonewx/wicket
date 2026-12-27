// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package userinfo

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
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

// newReferenceUserInfoPipeline issues reference tokens to ro.client and keeps
// them in a faultyReferenceTokenStore.
func newReferenceUserInfoPipeline(t testing.TB) (*integration_common.WicketPipeline, *faultyReferenceTokenStore) {
	store := &faultyReferenceTokenStore{ReferenceTokenStore: storage_impl.NewReferenceTokenStore()}
	pipeline := newUserInfoPipelineWith(t, func(p *integration_common.WicketPipeline) {
		for _, client := range p.Clients {
			client.AccessTokenType = wicket.AccessTokenTypeReference
		}
		p.ReferenceTokenStore = store
		p.Root.ServerConfig().SetHandleStorage(storage.HandleStorageHashed)
	})
	return pipeline, store
}

func getUserInfo(t *testing.T, pipeline *integration_common.WicketPipeline, token string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, pipeline.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)

	response, err := pipeline.BackChannelClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response, string(body)
}

func requireFixedServerError(t *testing.T, response *http.Response, body string) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, response.StatusCode, "body: %s", body)
	require.Equal(t, internalServerErrorBody, body)
	require.NotContains(t, body, "injected-failure-detail")
	require.Empty(t, response.Header.Values("WWW-Authenticate"))
}

func TestUserInfoReferenceStoreFailureIsServerError(t *testing.T) {
	pipeline, store := newReferenceUserInfoPipeline(t)
	token := passwordToken(t, pipeline)
	require.NotContains(t, token, ".", "ro.client must receive a reference token")

	response, body := getUserInfo(t, pipeline, token)
	require.Equal(t, http.StatusOK, response.StatusCode, "body: %s", body)

	store.failReads.Store(true)
	response, body = getUserInfo(t, pipeline, token)
	requireFixedServerError(t, response, body)

	store.failReads.Store(false)
	response, body = getUserInfo(t, pipeline, token)
	require.Equal(t, http.StatusOK, response.StatusCode, "body: %s", body)
}

func TestUserInfoUnknownReferenceHandleIsUnauthorized(t *testing.T) {
	pipeline, _ := newReferenceUserInfoPipeline(t)

	response, body := getUserInfo(t, pipeline, "no-such-handle")
	require.Equal(t, http.StatusUnauthorized, response.StatusCode, "body: %s", body)
	require.Equal(t, []string{`Bearer realm="wicket", error="invalid_token"`}, response.Header.Values("WWW-Authenticate"))
}

func TestUserInfoValidationKeySetupErrorIsServerError(t *testing.T) {
	pipeline := newUserInfoPipeline(t)
	token := passwordToken(t, pipeline)
	require.Equal(t, 2, strings.Count(token, "."), "ro.client must receive a JWT")

	bogus, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pipeline.ValidationKeysStores = []storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
		{Key: &bogus.PublicKey, SigningAlgorithm: "bogus-alg"},
	})}

	response, body := getUserInfo(t, pipeline, token)
	requireFixedServerError(t, response, body)
}
