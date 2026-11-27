// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package pushedauthorization

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// pushedStoreFailure is the error text of an injected pushed request store
// failure; neither a response nor the server log may carry it, the log names
// its type (DW-614).
const pushedStoreFailure = "pushed store unreachable: injected-pushed-detail"

type pushedStoreUnavailable struct{}

func (pushedStoreUnavailable) Error() string { return pushedStoreFailure }

// failingReadStore is the scene's counting store whose reads fail while
// failGet is set.
type failingReadStore struct {
	*countingStore
	failGet atomic.Bool
}

func (s *failingReadStore) GetPushedAuthorizationRequest(ctx context.Context, key string) (*storage_models.PushedAuthorizationRequest, error) {
	if s.failGet.Load() {
		return nil, pushedStoreUnavailable{}
	}
	return s.countingStore.GetPushedAuthorizationRequest(ctx, key)
}

// lockedBuffer is a bytes.Buffer safe for the server's concurrent writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A pushed request store failure while the authorize endpoint resolves the
// request_uri is a server error whose cause reaches the server log: the
// pushed request survives and the same request_uri completes once the store
// is back.
func TestAuthorizePushedStoreFailureIsLoggedServerError(t *testing.T) {
	t.Parallel()
	failing := &failingReadStore{}
	logs := &lockedBuffer{}
	s := newScene(t, sceneOptions{configure: func(p *integration_common.WicketPipeline) {
		cfg := p.Root.ServerConfig()
		cfg.SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		cfg.SetPushedAuthorizationRequestStore(failing)
	}})
	failing.countingStore = s.store
	requestURI := s.push(parClient)
	s.login()

	failing.failGet.Store(true)
	r := s.fetch(s.authorizeUrl(parClient, requestURI))
	assertFixedServerError(t, r)
	for _, leaked := range []string{pushedStoreFailure, "injected-pushed-detail"} {
		if strings.Contains(r.body, leaked) || strings.Contains(r.header.Get("Location"), leaked) {
			t.Fatalf("response carries %q: %+v", leaked, r)
		}
	}
	if s.record(requestURI) == nil {
		t.Fatal("pushed request consumed by a failed store read")
	}
	record := logs.String()
	// The store failure reaches the log by its Go type only (DW-614).
	if !strings.Contains(record, "Pushed authorization request store failed while resolving request_uri") ||
		!strings.Contains(record, "pushedauthorization.pushedStoreUnavailable") || !strings.Contains(record, "clientId="+parClient) {
		t.Fatalf("log = %q, want the pushed store failure for the client", record)
	}
	for _, leaked := range []string{pushedStoreFailure, "injected-pushed-detail"} {
		if strings.Contains(record, leaked) {
			t.Fatalf("log carries %q: %q", leaked, record)
		}
	}

	failing.failGet.Store(false)
	if o := s.authorize(s.authorizeUrl(parClient, requestURI)); o.code == "" {
		t.Fatalf("no code once the store is back: %+v", o)
	}
}
