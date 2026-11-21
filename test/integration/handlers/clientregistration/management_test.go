// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

// countingStore is the in-memory registration store with a count of its
// updates, the hashed secrets they committed and an optional hook run
// before each update, which fails it with a non-nil error. Writes through
// the embedded store bypass the count and the hook.
type countingStore struct {
	*storage_memory.MemoryClientRegistrationStore
	mu        sync.Mutex
	updates   int
	committed []string
	onUpdate  func(update int) error
}

func (s *countingStore) UpdateClientRegistration(ctx context.Context, registration *models.ClientRegistration, expectedRevision int) (int, error) {
	s.mu.Lock()
	s.updates++
	update, hook := s.updates, s.onUpdate
	s.mu.Unlock()
	if hook != nil {
		if err := hook(update); err != nil {
			return 0, err
		}
	}
	revision, err := s.MemoryClientRegistrationStore.UpdateClientRegistration(ctx, registration, expectedRevision)
	if err == nil {
		s.mu.Lock()
		for _, secret := range registration.Client.ClientSecrets {
			s.committed = append(s.committed, secret.Value)
		}
		s.mu.Unlock()
	}
	return revision, err
}

func (s *countingStore) counts() (int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates, append([]string(nil), s.committed...)
}

func (s *countingStore) setHook(hook func(int) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onUpdate = hook
}

// newManagedHost starts a host whose handlers read and write through a
// countingStore.
func newManagedHost(t *testing.T) (*integration_common.ClientRegistrationHost, *countingStore) {
	t.Helper()
	store := &countingStore{MemoryClientRegistrationStore: storage_memory.NewMemoryClientRegistrationStore()}
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		Declare: func(cfg *di.ServerConfig) { cfg.SetClientRegistrationStore(store) },
	})
	return host, store
}

func managementRequest(t *testing.T, host *integration_common.ClientRegistrationHost, method, clientId, token, body string) *http.Request {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	target := host.TestServer.URL + "/" + wicket.ProtocolRoutePathsClientRegistration + "?" + url.Values{"client_id": {clientId}}.Encode()
	request, err := http.NewRequest(method, target, reader)
	require.NoError(t, err)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return request
}

// tokenFor asks the token endpoint for a client credentials token with a
// client secret.
func tokenFor(t *testing.T, host *integration_common.ClientRegistrationHost, clientId, secret string) reply {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {integration_common.ClientRegistrationHostApiScope}}
	request, err := http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(clientId), url.QueryEscape(secret))
	return send(t, host, request)
}

func registerSecretClient(t *testing.T, host *integration_common.ClientRegistrationHost, metadata string) (clientId, secret, token string) {
	t.Helper()
	r := register(t, host, metadata, "")
	require.Equal(t, http.StatusCreated, r.status, r.raw)
	return r.text("client_id"), r.text("client_secret"), r.text("registration_access_token")
}

// Concurrent reads of a secret client each commit their own secret; only
// the last committed one authenticates.
func TestConcurrentReadsRotateTheSecret(t *testing.T) {
	t.Parallel()
	host, store := newManagedHost(t)
	clientId, original, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`)

	const reads = 5
	// The first write of every read waits until all reads have read
	// revision 1, so all but one of them conflict and retry.
	released := make(chan struct{})
	store.setHook(func(update int) error {
		if update <= reads {
			if update == reads {
				close(released)
			}
			select {
			case <-released:
			case <-time.After(5 * time.Second):
				return fmt.Errorf("only %d of %d reads reached their write", update, reads)
			}
		}
		return nil
	})
	type outcome struct {
		status int
		secret string
		err    error
	}
	outcomes := make([]outcome, reads)
	var wait sync.WaitGroup
	start := make(chan struct{})
	client := host.TestServer.Client()
	for i := range reads {
		request := managementRequest(t, host, http.MethodGet, clientId, token, "")
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			response, err := client.Do(request)
			if err != nil {
				outcomes[i].err = err
				return
			}
			defer response.Body.Close()
			var body map[string]any
			if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
				outcomes[i] = outcome{status: response.StatusCode, err: err}
				return
			}
			secret, _ := body["client_secret"].(string)
			if body["registration_access_token"] != token {
				err = fmt.Errorf("registration_access_token = %v", body["registration_access_token"])
			}
			outcomes[i] = outcome{status: response.StatusCode, secret: secret, err: err}
		}()
	}
	close(start)
	wait.Wait()

	secrets := map[string]bool{}
	for _, o := range outcomes {
		require.NoError(t, o.err)
		require.Equal(t, http.StatusOK, o.status)
		require.NotEmpty(t, o.secret)
		secrets[o.secret] = true
	}
	require.Len(t, secrets, reads, "the reads answered a secret twice")

	updates, committed := store.counts()
	require.Greater(t, updates, reads, "no read retried a conflict")
	require.Len(t, committed, reads, "every read commits exactly once")
	for secret := range secrets {
		require.Contains(t, committed, utils.Sha256(secret), "an answered secret was not committed")
	}

	registration, err := store.FindClientRegistration(context.Background(), clientId)
	require.NoError(t, err)
	require.Equal(t, 1+reads, registration.Revision)
	require.Len(t, registration.Client.ClientSecrets, 1)
	final := registration.Client.ClientSecrets[0].Value
	require.Contains(t, committed, final)

	accepted := 0
	for secret := range secrets {
		r := tokenFor(t, host, clientId, secret)
		if utils.Sha256(secret) == final {
			require.Equal(t, http.StatusOK, r.status, r.raw)
			require.NotEmpty(t, r.text("access_token"))
			accepted++
			continue
		}
		require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
		require.Equal(t, "invalid_client", r.field("error"))
	}
	require.Equal(t, 1, accepted)
	require.Equal(t, http.StatusUnauthorized, tokenFor(t, host, clientId, original).status, "the registered secret still authenticates")
}

func TestManagementRefusesWithoutAValidToken(t *testing.T) {
	t.Parallel()
	host, store := newManagedHost(t)

	tests := map[string]struct {
		token     func(token string) string
		noDigest  bool
		challenge string
	}{
		"no token":         {token: func(string) string { return "" }, challenge: "Bearer"},
		"wrong token":      {token: func(string) string { return "wrong" }, challenge: `Bearer error="invalid_token"`},
		"no stored digest": {token: func(token string) string { return token }, noDigest: true, challenge: `Bearer error="invalid_token"`},
	}
	for name, tc := range tests {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			t.Run(method+" "+name, func(t *testing.T) {
				t.Parallel()
				clientId, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`)
				if tc.noDigest {
					registration, err := store.FindClientRegistration(context.Background(), clientId)
					require.NoError(t, err)
					registration.RegistrationAccessTokenDigest = ""
					_, err = store.MemoryClientRegistrationStore.UpdateClientRegistration(context.Background(), registration, registration.Revision)
					require.NoError(t, err)
				}
				before, err := store.FindClientRegistration(context.Background(), clientId)
				require.NoError(t, err)

				body := ""
				if method == http.MethodPut {
					body = `{"client_id":"` + clientId + `","grant_types":["client_credentials"],"client_name":"B"}`
				}
				r := send(t, host, managementRequest(t, host, method, clientId, tc.token(token), body))
				require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
				require.Equal(t, tc.challenge, r.header.Get("WWW-Authenticate"))
				require.NotContains(t, r.raw, "client_secret")

				after, err := store.FindClientRegistration(context.Background(), clientId)
				require.NoError(t, err)
				require.Equal(t, before, after)
			})
		}
	}

	t.Run("unknown client", func(t *testing.T) {
		t.Parallel()
		_, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`)
		r := send(t, host, managementRequest(t, host, http.MethodGet, "unknown", token, ""))
		require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
		require.Equal(t, `Bearer error="invalid_token"`, r.header.Get("WWW-Authenticate"))
	})
	t.Run("deletion", func(t *testing.T) {
		t.Parallel()
		clientId, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`)
		r := send(t, host, managementRequest(t, host, http.MethodDelete, clientId, token, ""))
		require.Equal(t, http.StatusNoContent, r.status, r.raw)
		_, err := store.FindClientRegistration(context.Background(), clientId)
		require.ErrorIs(t, err, storage.ErrNotFound)
		r = send(t, host, managementRequest(t, host, http.MethodGet, clientId, token, ""))
		require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
		require.Equal(t, `Bearer error="invalid_token"`, r.header.Get("WWW-Authenticate"))
	})
	t.Run("other methods", func(t *testing.T) {
		t.Parallel()
		clientId, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`)
		r := send(t, host, managementRequest(t, host, http.MethodPatch, clientId, token, `{}`))
		require.Equal(t, http.StatusMethodNotAllowed, r.status, r.raw)
		require.Equal(t, "GET, PUT, DELETE", r.header.Get("Allow"))
	})
}

func TestUpdateRetriesARevisionConflict(t *testing.T) {
	t.Parallel()
	conflict := fmt.Errorf("injected: %w", storage.ErrVersionConflict)

	t.Run("one conflict", func(t *testing.T) {
		t.Parallel()
		host, store := newManagedHost(t)
		clientId, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api","client_name":"A"}`)
		store.setHook(func(update int) error {
			if update == 1 {
				return conflict
			}
			return nil
		})

		r := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token, `{"client_id":"`+clientId+`","grant_types":["client_credentials"],"scope":"api","client_name":"B"}`))
		require.Equal(t, http.StatusOK, r.status, r.raw)
		require.Equal(t, "B", r.field("client_name"))
		updates, _ := store.counts()
		require.Equal(t, 2, updates)

		client, err := host.ClientStore(t).FindClientById(context.Background(), clientId)
		require.NoError(t, err)
		require.Equal(t, "B", client.ClientName)
	})
	t.Run("persistent conflicts", func(t *testing.T) {
		t.Parallel()
		host, store := newManagedHost(t)
		clientId, _, token := registerSecretClient(t, host, `{"grant_types":["client_credentials"],"scope":"api","client_name":"A"}`)
		before, err := store.FindClientRegistration(context.Background(), clientId)
		require.NoError(t, err)
		store.setHook(func(int) error { return conflict })

		r := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token, `{"client_id":"`+clientId+`","grant_types":["client_credentials"],"scope":"api","client_name":"B"}`))
		require.Equal(t, http.StatusInternalServerError, r.status, r.raw)
		require.NotContains(t, r.raw, "client_secret")
		updates, _ := store.counts()
		require.Equal(t, 5, updates)

		after, err := store.FindClientRegistration(context.Background(), clientId)
		require.NoError(t, err)
		require.Equal(t, before, after)
	})
}

func TestUpdateOfTheRedirectUris(t *testing.T) {
	t.Parallel()
	host, store := newManagedHost(t)
	clientId, secret, token := registerSecretClient(t, host,
		`{"grant_types":["authorization_code","client_credentials"],"redirect_uris":["https://app.example/cb"],"scope":"openid api"}`)
	before, err := store.FindClientRegistration(context.Background(), clientId)
	require.NoError(t, err)

	r := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token,
		`{"client_id":"`+clientId+`","grant_types":["authorization_code","client_credentials"],"redirect_uris":["https://app.example/other"],"scope":"openid api"}`))
	require.Equal(t, http.StatusOK, r.status, r.raw)
	require.Equal(t, "no-store", r.header.Get("Cache-Control"))
	require.Equal(t, "no-cache", r.header.Get("Pragma"))
	require.Equal(t, token, r.text("registration_access_token"))
	require.Equal(t, host.TestServer.URL+"/connect/register?client_id="+url.QueryEscape(clientId), r.text("registration_client_uri"))
	require.NotContains(t, r.body, "client_secret")

	client, err := host.ClientStore(t).FindClientById(context.Background(), clientId)
	require.NoError(t, err)
	require.Equal(t, []string{"https://app.example/other"}, client.RedirectUris)

	after, err := store.FindClientRegistration(context.Background(), clientId)
	require.NoError(t, err)
	require.Equal(t, before.Revision+1, after.Revision)
	require.Equal(t, before.RegistrationAccessTokenDigest, after.RegistrationAccessTokenDigest)
	require.True(t, before.RegistrationTime.Equal(after.RegistrationTime))

	token2 := tokenFor(t, host, clientId, secret)
	require.Equal(t, http.StatusOK, token2.status, token2.raw)
	require.NotEmpty(t, token2.text("access_token"))
}
