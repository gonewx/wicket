// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package pushedauthorization

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// clientStoreFailure is the error text of an injected client store failure;
// no response may carry it.
const clientStoreFailure = "client store unreachable: injected-failure-detail"

const internalServerErrorBody = "Internal Server Error\n"

type clientStoreUnavailable struct{}

func (clientStoreUnavailable) Error() string { return clientStoreFailure }

// faultyClientStore is the in-memory client store that counts lookups and
// fails them on demand: every lookup while failAll is set, or only the
// lookup numbered failAt (1-based, 0 for none).
type faultyClientStore struct {
	*storage_memory.MemoryClientStore
	lookups atomic.Int64
	failAll atomic.Bool
	failAt  atomic.Int64
}

func (s *faultyClientStore) FindClientById(ctx context.Context, clientId string) (*storage_models.Client, error) {
	n := s.lookups.Add(1)
	if s.failAll.Load() || n == s.failAt.Load() {
		return nil, clientStoreUnavailable{}
	}
	return s.MemoryClientStore.FindClientById(ctx, clientId)
}

// newFaultyClientScene builds a scene whose client store is a
// faultyClientStore over the scene's clients.
func newFaultyClientScene(t *testing.T) (*scene, *faultyClientStore) {
	t.Helper()
	faulty := &faultyClientStore{}
	s := newScene(t, sceneOptions{configure: func(p *integration_common.WicketPipeline) {
		memory, err := storage_memory.NewMemoryClientStore(p.Clients)
		if err != nil {
			t.Fatal(err)
		}
		faulty.MemoryClientStore = memory
		p.ClientStore = faulty
	}})
	return s, faulty
}

// fetch requests target with the browser, which follows no redirect, and
// returns the whole reply.
func (s *scene) fetch(target string) reply {
	s.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = s.pipeline.TestServer.URL + target
	}
	response, err := s.pipeline.BrowserClient.Get(target)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return reply{status: response.StatusCode, header: response.Header, body: string(body)}
}

// assertFixedServerError checks that r is the hosting middleware's fixed 500
// response and names neither a protocol error nor the store failure.
func assertFixedServerError(t *testing.T, r reply) {
	t.Helper()
	if r.status != http.StatusInternalServerError {
		t.Fatalf("status %d location %q body %q, want 500", r.status, r.header.Get("Location"), r.body)
	}
	if r.body != internalServerErrorBody {
		t.Fatalf("body = %q, want %q", r.body, internalServerErrorBody)
	}
	location := r.header.Get("Location")
	for _, leaked := range []string{"unauthorized_client", "server_error", clientStoreFailure, "injected-failure-detail"} {
		if strings.Contains(r.body, leaked) || strings.Contains(location, leaked) {
			t.Fatalf("response carries %q: location %q body %q", leaked, location, r.body)
		}
	}
}

// A client store failure at the authorize entry is a server error: the pushed
// request survives and the same request_uri completes once the store is
// back.
func TestAuthorizeClientStoreFailureIsServerError(t *testing.T) {
	t.Parallel()
	s, clients := newFaultyClientScene(t)
	requestURI := s.push(parClient)
	s.login()

	clients.failAll.Store(true)
	assertFixedServerError(t, s.fetch(s.authorizeUrl(parClient, requestURI)))
	if s.record(requestURI) == nil {
		t.Fatal("pushed request consumed by a failed client lookup")
	}

	clients.failAll.Store(false)
	if o := s.authorize(s.authorizeUrl(parClient, requestURI)); o.code == "" {
		t.Fatalf("no code once the store is back: %+v", o)
	}
}

// A client store failure when the browser returns from login is a server
// error: the pushed request survives and the same callback completes once
// the store is back.
func TestAuthorizeCallbackClientStoreFailureIsServerError(t *testing.T) {
	t.Parallel()
	s, clients := newFaultyClientScene(t)
	requestURI := s.push(parClient)

	o := s.authorize(s.authorizeUrl(parClient, requestURI))
	if o.login == "" {
		t.Fatalf("no login redirect: %+v", o)
	}
	back := s.loginThrough(o.login)

	clients.failAll.Store(true)
	assertFixedServerError(t, s.fetch(back))
	if s.record(requestURI) == nil {
		t.Fatal("pushed request consumed by a failed client lookup")
	}

	clients.failAll.Store(false)
	if final := s.authorize(back); final.code == "" {
		t.Fatalf("no code once the store is back: %+v", final)
	}
}

// A client store failure while the pushed request is validated, after the
// client authenticated, is a server error and stores nothing.
func TestPushClientStoreFailureIsServerError(t *testing.T) {
	t.Parallel()
	s, clients := newFaultyClientScene(t)

	// Count the lookups of a successful push; the last one is the client
	// load of request validation, the earlier ones authenticate the client.
	before := clients.lookups.Load()
	s.push(parClient)
	perPush := clients.lookups.Load() - before
	if perPush < 2 {
		t.Fatalf("a push looked the client up %d times, want authentication and validation", perPush)
	}
	writes := s.store.writes.Load()

	clients.failAt.Store(clients.lookups.Load() + perPush)
	assertFixedServerError(t, s.postForm("/"+wicket.ProtocolRoutePathsPushedAuthorization, authorizationParameters(parClient), parClient, nil))
	if got := s.store.writes.Load(); got != writes {
		t.Fatalf("store writes = %d, want %d", got, writes)
	}
}
