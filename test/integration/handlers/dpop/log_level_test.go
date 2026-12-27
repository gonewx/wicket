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

func (b *lockedBuffer) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.text.Reset()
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

// Anybody can send a proof, so a proof that is refused is only information. A
// valid token presented without the key it is bound to may have been stolen.
func TestDPoPRefusalLogLevel(t *testing.T) {
	logs := &lockedBuffer{}
	s := newScene(t, sceneOptions{
		enable: true, pushedAuthorization: true, nonceKeys: nonceKeys(t, nonceKey("a", 1)),
		logger: slog.New(slog.NewTextHandler(logs, nil)),
	})
	key, other := newProofKey(t), newProofKey(t)
	require.Equal(t, http.StatusBadRequest, s.token(passwordRequest(publicClientId), "x").status)
	nonce := s.token(passwordRequest(publicClientId), s.proof(key, proofSpec{})).header.Get(wicket.DPoPNonceHeaderName)
	require.NotEmpty(t, nonce)
	issued := s.token(passwordRequest(publicClientId), s.proof(key, withNonce(nonce)))
	require.Equal(t, http.StatusOK, issued.status, issued.body)
	bound := issued.field("access_token")
	unbound := s.issue(publicClientId, nil)
	replayed := s.userInfoProof(key, bound, withNonce(nonce))
	requireUserInfo(t, "first use", s.userInfo(userInfoRequest{authorization: "DPoP " + bound, proofs: []string{replayed}}))

	userInfo := func(scheme, token string, proofs ...string) func() reply {
		return func() reply { return s.userInfo(userInfoRequest{authorization: scheme + " " + token, proofs: proofs}) }
	}
	logs.clear()
	const atToken, atUserInfo = "DPoP proof rejected", "userinfo DPoP request rejected"
	for name, tc := range map[string]struct {
		send           func() reply
		status         int
		message, level string
	}{
		"token, invalid proof":            {func() reply { return s.token(passwordRequest(publicClientId), "x") }, 400, atToken, "INFO"},
		"token, no nonce":                 {func() reply { return s.token(passwordRequest(publicClientId), s.proof(key, proofSpec{})) }, 400, atToken, "INFO"},
		"pushed request, invalid proof":   {func() reply { return s.push(nil, dpopHeader("x")) }, 400, atToken, "INFO"},
		"userinfo, invalid proof":         {userInfo("DPoP", bound, "x"), 401, atUserInfo, "INFO"},
		"userinfo, no nonce":              {userInfo("DPoP", bound, s.userInfoProof(key, bound, proofSpec{})), 401, atUserInfo, "INFO"},
		"userinfo, token not bound":       {userInfo("DPoP", unbound, s.userInfoProof(key, unbound, withNonce(nonce))), 401, atUserInfo, "WARN"},
		"userinfo, proof of another key":  {userInfo("DPoP", bound, s.userInfoProof(other, bound, withNonce(nonce))), 401, atUserInfo, "WARN"},
		"userinfo, bound token as bearer": {userInfo("Bearer", bound), 401, atUserInfo, "WARN"},
		"userinfo, proof replayed":        {userInfo("DPoP", bound, replayed), 401, atUserInfo, "WARN"},
	} {
		require.Equal(t, tc.status, tc.send().status, name)
		records := logs.lines(tc.message)
		require.Len(t, records, 1, name)
		require.Contains(t, records[0], "level="+tc.level+" ", name)
		require.NotContains(t, records[0], bound, name)
		logs.clear()
	}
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
