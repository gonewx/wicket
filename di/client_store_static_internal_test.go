// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func findStatic(t *testing.T, cfg *ServerConfig, id string) *storage_models.Client {
	t.Helper()
	client, err := clientStoreSource(cfg).FindClientById(context.Background(), id)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		t.Fatal(err)
	}
	return client
}

func TestStaticClientsAreIndexedOnce(t *testing.T) {
	cfg := &ServerConfig{}
	cfg.SetClients([]*storage_models.Client{nil, seamTestClient("a", true, "", "")})
	if clientStoreSource(cfg) != clientStoreSource(cfg) {
		t.Error("the index is built for every request")
	}
	empty := &ServerConfig{}
	if clientStoreSource(empty) != clientStoreSource(empty) {
		t.Error("the index of no clients is built for every request")
	}
}

// A client put into the slice in use is not supported and, unlike one in
// another slice, is not found: what the container resolves did not read the
// whole list again.
func TestResolvedClientStoresShareTheIndex(t *testing.T) {
	root := newClientSeamRoot(t)
	cfg := root.ServerConfig()
	clients := []*storage_models.Client{seamTestClient("a", true, "", ""), seamTestClient("b", true, "", "")}
	cfg.SetClients(clients)
	cfg.AllowInMemoryFallback()
	cfg.Freeze()
	find := func(id string) error {
		_, err := godi.GetRequired[storage.ClientStore](root).FindClientById(context.Background(), id)
		return err
	}
	if err := errors.Join(find("a"), find("b")); err != nil {
		t.Fatal(err)
	}
	clients[1] = seamTestClient("c", true, "", "")
	if err := find("c"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("the list is read for every request: %v", err)
	}
	// The client that is gone is refused all the same.
	if err := find("b"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("a client no longer in the list is found: %v", err)
	}
}

// Clients moved or given another id in the slice in use are refused, and served
// again from another slice.
func TestStaticClientsChangedInPlaceAreRefused(t *testing.T) {
	for name, change := range map[string]func([]*storage_models.Client){
		"moved":      func(c []*storage_models.Client) { c[0], c[1] = c[1], c[0] },
		"another id": func(c []*storage_models.Client) { c[0].ClientId, c[1].ClientId = "c", "d" },
	} {
		t.Run(name, func(t *testing.T) {
			current := []*storage_models.Client{seamTestClient("a", true, "", ""), seamTestClient("b", true, "", "")}
			cfg := &ServerConfig{}
			cfg.SetClientsProvider(func() []*storage_models.Client { return current })
			if findStatic(t, cfg, "a") == nil || findStatic(t, cfg, "b") == nil {
				t.Fatal("a client of the list is not found")
			}
			change(current)
			for _, id := range []string{"a", "b", "c", "d"} {
				if findStatic(t, cfg, id) != nil {
					t.Errorf("%s is found after the change in place", id)
				}
			}
			current = slices.Clone(current)
			for _, client := range current {
				if findStatic(t, cfg, client.ClientId) == nil {
					t.Errorf("%s is not found in another slice", client.ClientId)
				}
			}
		})
	}
}

func TestStaticClientsFollowTheProvider(t *testing.T) {
	first := seamTestClient("a", true, "", "")
	current := []*storage_models.Client{first, seamTestClient("b", true, "", "")}
	cfg := &ServerConfig{}
	cfg.SetClientsProvider(func() []*storage_models.Client { return current })
	if findStatic(t, cfg, "a") == nil || findStatic(t, cfg, "b") == nil {
		t.Fatal("a client of the list is not found")
	}

	changed := seamTestClient("a", true, "", "")
	changed.ClientName = "changed"
	current = []*storage_models.Client{changed, seamTestClient("c", true, "", "")}
	if client := findStatic(t, cfg, "a"); client == nil || client.ClientName != "changed" {
		t.Error("the changed client is not served")
	}
	if findStatic(t, cfg, "b") != nil || findStatic(t, cfg, "c") == nil {
		t.Error("another list of the same length is not followed")
	}
	current = current[:1]
	if findStatic(t, cfg, "a") == nil || findStatic(t, cfg, "c") != nil {
		t.Error("a shorter list is not followed")
	}
	current = nil
	if findStatic(t, cfg, "a") != nil {
		t.Error("an empty list is not followed")
	}
}

// A list that cannot be served is refused on every use, and a good one after
// it is served.
func TestStaticClientsRefuseABadListEveryTime(t *testing.T) {
	for name, bad := range map[string][]*storage_models.Client{
		"duplicate id": {seamTestClient("a", true, "", ""), seamTestClient("a", true, "", "")},
		"no id":        {seamTestClient("", true, "", "")},
	} {
		t.Run(name, func(t *testing.T) {
			current := []*storage_models.Client{seamTestClient("a", true, "", "")}
			good := current
			cfg := &ServerConfig{}
			cfg.SetClientsProvider(func() []*storage_models.Client { return current })
			clientStoreSource(cfg)
			current = bad
			for range 2 {
				func() {
					defer func() {
						if recover() == nil {
							t.Error("the list is served")
						}
					}()
					clientStoreSource(cfg)
				}()
			}
			current = good
			if findStatic(t, cfg, "a") == nil {
				t.Error("the good list is not served")
			}
		})
	}
}

// Whatever a request does to the client it was given, neither the client of
// the host nor another request sees it.
func TestStaticClientsAreCopiedForEachRequest(t *testing.T) {
	registered := seamTestClient("a", true, "", "https://a.example")
	registered.AllowedScopes = append(make([]string, 0, 8), "openid")
	cfg := &ServerConfig{}
	cfg.SetClients([]*storage_models.Client{registered})

	one, other := findStatic(t, cfg, "a"), findStatic(t, cfg, "a")
	one.ClientName = "changed"
	one.Enabled = false
	_ = append(one.AllowedScopes, "offline_access")
	_ = append(one.AllowedCorsOrigins, "https://b.example")
	for name, client := range map[string]*storage_models.Client{"registered": registered, "other": other} {
		if client.ClientName != "" || !client.Enabled {
			t.Errorf("the %s client was changed", name)
		}
	}
	if spare := registered.AllowedScopes[:2][1]; spare != "" {
		t.Errorf("%q was written behind the scopes of the registered client", spare)
	}
}

func TestClientForRequestLeavesNoSpareCapacity(t *testing.T) {
	client := storage_models.NewClient()
	lists := 0
	for _, field := range reflect.VisibleFields(reflect.TypeFor[storage_models.Client]()) {
		if field.IsExported() && field.Type.Kind() == reflect.Slice {
			reflect.ValueOf(client).Elem().FieldByIndex(field.Index).Set(reflect.MakeSlice(field.Type, 1, 4))
			lists++
		}
	}
	if lists == 0 {
		t.Fatal("no lists")
	}
	copied := reflect.ValueOf(clientForRequest(client)).Elem()
	for _, field := range reflect.VisibleFields(reflect.TypeFor[storage_models.Client]()) {
		if field.IsExported() && field.Type.Kind() == reflect.Slice {
			if list := copied.FieldByIndex(field.Index); list.Len() != 1 || list.Cap() != 1 {
				t.Errorf("%s has length %d and capacity %d", field.Name, list.Len(), list.Cap())
			}
		}
	}
}

// While the provider replaces its list, every request sees one list whole.
func TestStaticClientsWhileTheProviderReplacesItsList(t *testing.T) {
	const generations, size = 4, 50
	var lists [generations][]*storage_models.Client
	for generation := range lists {
		for i := range size {
			client := seamTestClient(fmt.Sprint("client-", i), true, "", "")
			client.ClientName = fmt.Sprint(generation)
			lists[generation] = append(lists[generation], client)
		}
	}
	var current atomic.Int64
	cfg := &ServerConfig{}
	cfg.SetClientsProvider(func() []*storage_models.Client { return lists[current.Load()%generations] })
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 200 {
				current.Add(1)
				store := clientStoreSource(cfg)
				seen := map[string]bool{}
				for i := range size {
					client, err := store.FindClientById(context.Background(), fmt.Sprint("client-", i))
					if err != nil {
						t.Error(err)
						return
					}
					seen[client.ClientName] = true
				}
				if len(seen) != 1 {
					t.Errorf("one request saw the lists %v", seen)
				}
			}
		})
	}
	group.Wait()
	want := fmt.Sprint(current.Load() % generations)
	if client := findStatic(t, cfg, "client-0"); client == nil || client.ClientName != want {
		t.Error("the current list does not decide")
	}
}
