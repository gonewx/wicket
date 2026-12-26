// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// sharedClientStore is a client store of a host that hands the same client to
// every request.
type sharedClientStore map[string]*models.Client

func (s sharedClientStore) FindClientById(_ context.Context, id string) (*models.Client, error) {
	if client, ok := s[id]; ok {
		return client, nil
	}
	return nil, storage.ErrNotFound
}

func (sharedClientStore) FindClientsByAllowedOrigin(context.Context, string) ([]*models.Client, error) {
	return nil, nil
}

// sharedScopesServer serves two clients, "app" and "other", from one array of
// scopes: "openid", "api.read" and, for other only, "loose".
func sharedScopesServer(t *testing.T) (h http.Handler, s *setup, scopes []string) {
	t.Helper()
	scopes = append(make([]string, 0, 8), "openid", "api.read", "loose")
	h = tokenServer(t, func(made *setup) {
		s = made
		other := *s.client
		s.client.AllowedScopes = scopes[:2]
		other.ClientId = "other"
		other.AllowedScopes = scopes[:3]
		s.config.SetClientStore(sharedClientStore{"app": s.client, "other": &other})
	})
	return h, s, scopes
}

// Working out the default scopes must not write into the array behind the
// scopes of a client, which concurrent requests share.
func TestDeviceAuthorizationWithoutScopeLeavesASharedClientAlone(t *testing.T) {
	h, _, scopes := sharedScopesServer(t)
	want := slices.Clone(scopes[:cap(scopes)])
	var group sync.WaitGroup
	for i := range 8 {
		group.Go(func() {
			if code, body := post(h, "/connect/deviceauthorization", "client_id", []string{"app", "other"}[i%2]); code != http.StatusOK {
				t.Errorf("%d %v", code, body)
			}
		})
	}
	group.Wait()
	if got := scopes[:cap(scopes)]; !slices.Equal(got, want) {
		t.Errorf("the scopes of the host are %q, want %q", got, want)
	}
}

func TestDeviceAuthorizationWithoutScopeLeavesOtherClientsAlone(t *testing.T) {
	h, _, _ := sharedScopesServer(t)
	for _, request := range [][]string{
		{"client_id", "other", "scope", "loose"},
		{"client_id", "app"},
		{"client_id", "other", "scope", "loose"},
	} {
		if code, body := post(h, "/connect/deviceauthorization", request...); code != http.StatusOK {
			t.Errorf("%q: %d %v", request, code, body)
		}
	}
}

func TestDeviceAuthorizationWithoutScopeRequestsEveryScope(t *testing.T) {
	h, s, _ := sharedScopesServer(t)
	for _, tc := range []struct {
		client  string
		offline bool
		want    []string
	}{
		{"app", true, []string{"openid", "api.read", "offline_access"}},
		{"other", true, []string{"openid", "api.read", "loose", "offline_access"}},
		{"app", false, []string{"openid", "api.read"}},
	} {
		s.client.AllowOfflineAccess = tc.offline
		code, body := post(h, "/connect/deviceauthorization", "client_id", tc.client)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", tc.client, code, body)
		}
		stored, err := godi.GetRequired[services.DeviceFlowCodeService](s.root).FindByUserCode(t.Context(), fmt.Sprint(body["user_code"]))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(stored.RequestedScopes, tc.want) {
			t.Errorf("%s requested %q, want %q", tc.client, stored.RequestedScopes, tc.want)
		}
	}
}
