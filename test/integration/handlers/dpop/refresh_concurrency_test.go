// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/services"
)

// send posts values with proof to the token endpoint. Unlike token it may be
// called from any goroutine.
func (s *scene) send(ctx context.Context, values url.Values, proof string) (reply, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenEndpoint(), strings.NewReader(values.Encode()))
	if err != nil {
		return reply{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, proof)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return reply{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return reply{status: response.StatusCode, body: string(body), header: response.Header}, err
}

// The refresh token of a public client, bound to its proof key, under
// concurrent requests with that key and with another one.
func TestBoundRefreshTokenUnderConcurrency(t *testing.T) {
	t.Run("refresh", func(t *testing.T) {
		const rounds, requests = 5, 20
		s := newRotationScene(t, services.RefreshTokenKeptOnRedemption)
		key, other := newProofKey(t), newProofKey(t)
		issued := s.token(passwordRequest(publicClientId), s.proof(key, proofSpec{}))
		s.requireIssued("issue", issued, false)
		refreshToken := issued.field("refresh_token")
		require.NotEmpty(t, refreshToken)

		for range rounds {
			// Every other request has a proof of the other key.
			proofs := make([]string, requests)
			for i := range proofs {
				proofs[i] = s.proof([]proofKey{key, other}[i%2], proofSpec{})
			}
			replies, errs := make([]reply, requests), make([]error, requests)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range requests {
				wg.Go(func() {
					<-start
					replies[i], errs[i] = s.send(context.Background(), refreshRequest(publicClientId, refreshToken), proofs[i])
				})
			}
			close(start)
			wg.Wait()
			for i := range requests {
				require.NoError(t, errs[i])
				if i%2 == 1 {
					requireError(t, "another key", replies[i], "invalid_grant")
					continue
				}
				require.Equal(t, key.thumbprint(), s.requireIssued("the key", replies[i], false)["jkt"])
				require.Equal(t, refreshToken, replies[i].field("refresh_token"))
			}
		}
	})
}
