// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/replay"
)

// lockedBuffer collects the log of a scene.
type lockedBuffer struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

// lines returns the records with message since the last call.
func (b *lockedBuffer) lines(message string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []string
	for line := range strings.Lines(b.text.String()) {
		if strings.Contains(line, `msg="`+message+`"`) {
			found = append(found, line)
		}
	}
	if len(found) > 0 {
		b.text.Reset()
	}
	return found
}

// switchingRegistry fails the registrations with what fail returns once it
// is set.
type switchingRegistry struct {
	replay.Registry
	fail func(context.Context) error
}

func (r *switchingRegistry) Register(ctx context.Context, key string, expiresAt time.Time) error {
	if r.fail != nil {
		return r.fail(ctx)
	}
	return r.Registry.Register(ctx, key, expiresAt)
}

// The registry of the proofs is a store like any other: a caller that hangs
// up is no fault of it, but a cancellation nobody asked for is.
func TestDPoPRegistryLogLevel(t *testing.T) {
	untilLeft := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for name, tc := range map[string]struct {
		leave time.Duration
		fail  func(context.Context) error
		want  string
	}{
		"the registry reports a cancellation nobody asked for": {time.Minute, func(context.Context) error { return context.Canceled }, "ERROR"},
		"the caller leaves soon":                               {50 * time.Millisecond, untilLeft, "INFO"},
		"the caller leaves after a while":                      {1100 * time.Millisecond, untilLeft, "WARN"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &lockedBuffer{}
			registry := &switchingRegistry{Registry: replay.NewMemoryRegistry()}
			s := newScene(t, sceneOptions{enable: true, registry: registry, logger: slog.New(slog.NewTextHandler(logs, nil))})
			key := newProofKey(t)
			token := s.issue(publicClientId, &key)
			registry.fail = tc.fail

			ctx, cancel := context.WithTimeout(context.Background(), tc.leave)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.userInfoEndpoint(), nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", "DPoP "+token)
			request.Header.Set(wicket.DPoPHeaderName, s.userInfoProof(key, token, proofSpec{}))
			if response, err := s.pipeline.TestServer.Client().Do(request); err == nil {
				require.Equal(t, http.StatusInternalServerError, response.StatusCode)
				require.NoError(t, response.Body.Close())
			}

			var records []string
			require.Eventually(t, func() bool {
				records = logs.lines("DPoP proof could not be registered")
				return len(records) > 0
			}, 5*time.Second, 5*time.Millisecond)
			require.Len(t, records, 1)
			require.Contains(t, records[0], "level="+tc.want+" ")
			require.Contains(t, records[0], " elapsedMs=")
		})
	}
}
