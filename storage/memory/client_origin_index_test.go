// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

const manyClients = 1000

func registeredWith(id string, origins ...string) *models.ClientRegistration {
	client := models.NewClient()
	client.ClientId, client.AllowedCorsOrigins = id, origins
	return &models.ClientRegistration{Client: client}
}

func register(t *testing.T, store *MemoryClientRegistrationStore, id string, origins ...string) {
	t.Helper()
	if _, err := store.RegisterClient(context.Background(), registeredWith(id, origins...)); err != nil {
		t.Fatal(err)
	}
}

func accepting(*models.Client) bool { return true }

// A record that cannot be decoded makes every lookup that decodes it fail.
func TestOriginLookupDecodesOnlyMatches(t *testing.T) {
	store := NewMemoryClientRegistrationStore()
	for i := range manyClients {
		register(t, store, fmt.Sprint("client-", i), fmt.Sprintf("https://%d.example", i))
	}
	for id, record := range store.records {
		if id != "client-7" {
			record.client = []byte("not a client")
		}
	}
	for origin, want := range map[string]int{"https://unknown.example": 0, "https://7.example": 1} {
		clients, err := store.FindClientsByAllowedOrigin(context.Background(), origin)
		if err != nil || len(clients) != want {
			t.Errorf("%s: %d clients, %v", origin, len(clients), err)
		}
		allowed, err := store.AnyClientAllowsOrigin(context.Background(), origin, accepting)
		if err != nil || allowed != (want == 1) {
			t.Errorf("%s: allowed %v, %v", origin, allowed, err)
		}
	}
	if _, err := store.FindClientsByAllowedOrigin(context.Background(), "https://8.example"); err == nil {
		t.Error("a match that cannot be decoded is hidden")
	}
}

func TestSharedOriginDecodesOneClient(t *testing.T) {
	store := NewMemoryClientRegistrationStore()
	for i := range manyClients {
		register(t, store, fmt.Sprint("client-", i), "https://shared.example")
	}
	decoded := 0
	allowed, err := store.AnyClientAllowsOrigin(context.Background(), "https://shared.example", func(*models.Client) bool { decoded++; return true })
	if err != nil || !allowed || decoded != 1 {
		t.Fatalf("allowed %v after %d clients, %v", allowed, decoded, err)
	}
	// Allocations of the rest of the process and buffers that the race detector
	// drops from a sync.Pool only add to the count, so the least of many lookups
	// is closest to the truth. Work done by only some lookups would not show.
	work := func(store *MemoryClientRegistrationStore) float64 {
		least := math.Inf(1)
		for range 50 {
			least = min(least, testing.AllocsPerRun(1, func() {
				_, _ = store.AnyClientAllowsOrigin(context.Background(), "https://shared.example", accepting)
			}))
		}
		return least
	}
	few := NewMemoryClientRegistrationStore()
	for i := range 10 {
		register(t, few, fmt.Sprint("client-", i), "https://shared.example")
	}
	if a, b := work(few), work(store); b > a+2 {
		t.Errorf("%v allocations among %d clients, %v among 10", b, manyClients, a)
	}
	// One accepted client is found among many that are refused.
	allowed, err = store.AnyClientAllowsOrigin(context.Background(), "https://shared.example", func(c *models.Client) bool { return c.ClientId == "client-7" })
	if err != nil || !allowed {
		t.Errorf("the only accepted client is missed: %v", err)
	}
}

// The lock is held only while a few records are copied, unless all of them are
// refused.
func TestSharedOriginCopiesAFewRecords(t *testing.T) {
	store := NewMemoryClientRegistrationStore()
	for i := range manyClients {
		register(t, store, fmt.Sprint("client-", i), "https://shared.example")
	}
	for limit, more := range map[int]bool{8: true, manyClients: false, manyClients + 1: false} {
		records, left := store.recordsOf("https://shared.example", limit)
		if len(records) != min(limit, manyClients) || left != more {
			t.Errorf("limit %d: %d records, more = %v", limit, len(records), left)
		}
	}

	// Copying all records takes a slice of 8 bytes for each of them.
	bytesPerLookup := func(store *MemoryClientRegistrationStore) uint64 {
		const runs = 100
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			_, _ = store.AnyClientAllowsOrigin(context.Background(), "https://shared.example", accepting)
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / runs
	}
	few := NewMemoryClientRegistrationStore()
	for i := range 10 {
		register(t, few, fmt.Sprint("client-", i), "https://shared.example")
	}
	if a, b := bytesPerLookup(few), bytesPerLookup(store); b > a+4*manyClients {
		t.Errorf("%d bytes among %d clients, %d among 10", b, manyClients, a)
	}
}

func TestOriginLookupEndsWithTheContext(t *testing.T) {
	store := NewMemoryClientRegistrationStore()
	for i := range 50 {
		register(t, store, fmt.Sprint("client-", i), "https://shared.example")
	}
	ctx, cancel := context.WithCancel(context.Background())
	seen := 0
	_, err := store.AnyClientAllowsOrigin(ctx, "https://shared.example", func(*models.Client) bool { seen++; cancel(); return false })
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Errorf("%v after %d clients", err, seen)
	}
}

// requireIndexMatchesRecords compares the index with one built anew.
func requireIndexMatchesRecords(t *testing.T, store *MemoryClientRegistrationStore) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	entries := 0
	for id, record := range store.records {
		registration, err := record.decode()
		if err != nil {
			t.Fatal(err)
		}
		origins := slices.Compact(slices.Sorted(slices.Values(registration.Client.AllowedCorsOrigins)))
		for _, origin := range origins {
			if store.byOrigin[origin][id] != record {
				t.Errorf("%s of %s is not indexed", origin, id)
			}
		}
		entries += len(origins)
	}
	for origin, listed := range store.byOrigin {
		if len(listed) == 0 {
			t.Errorf("an empty entry is left for %s", origin)
		}
		entries -= len(listed)
	}
	if entries != 0 {
		t.Errorf("the index holds %d entries too many", -entries)
	}
}

func TestOriginIndexFollowsWrites(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryClientRegistrationStore()
	source := registeredWith("a", "https://one.example", "https://two.example", "https://one.example")
	if _, err := store.RegisterClient(ctx, source); err != nil {
		t.Fatal(err)
	}
	for i := range source.Client.AllowedCorsOrigins {
		source.Client.AllowedCorsOrigins[i] = "https://changed.example"
	}
	requireIndexMatchesRecords(t, store)

	// Refused writes leave the index as it is.
	if _, err := store.RegisterClient(ctx, registeredWith("a", "https://taken.example")); !errors.Is(err, storage.ErrDuplicateHandle) {
		t.Fatal(err)
	}
	if _, err := store.UpdateClientRegistration(ctx, registeredWith("a", "https://stale.example"), 9); !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatal(err)
	}
	if err := store.RemoveClientRegistration(ctx, "a", 9); !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatal(err)
	}
	requireIndexMatchesRecords(t, store)
	if clients, _ := store.FindClientsByAllowedOrigin(ctx, "https://one.example"); len(clients) != 1 {
		t.Errorf("%d clients for an origin listed twice", len(clients))
	}

	if _, err := store.UpdateClientRegistration(ctx, registeredWith("a", "https://two.example"), 1); err != nil {
		t.Fatal(err)
	}
	requireIndexMatchesRecords(t, store)
	if err := store.RemoveClientRegistration(ctx, "a", 2); err != nil {
		t.Fatal(err)
	}
	if len(store.byOrigin) != 0 {
		t.Errorf("a removed client is left in the index: %v", store.byOrigin)
	}
}

func TestOriginIndexUnderConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryClientRegistrationStore()
	var group sync.WaitGroup
	for worker := range 16 {
		group.Go(func() {
			for i := range 50 {
				id := fmt.Sprint(worker%4, "-", i)
				origin := fmt.Sprintf("https://%d.example", rand.IntN(5))
				_, _ = store.RegisterClient(ctx, registeredWith(id, origin))
				if registration, err := store.FindClientRegistration(ctx, id); err == nil {
					registration.Client.AllowedCorsOrigins = []string{fmt.Sprintf("https://%d.example", rand.IntN(5)), origin}
					_, _ = store.UpdateClientRegistration(ctx, registration, registration.Revision)
				}
				if i%3 == 0 {
					_ = store.RemoveClientRegistration(ctx, id, 2)
				}
				clients, err := store.FindClientsByAllowedOrigin(ctx, origin)
				if err != nil {
					t.Error(err)
				}
				for _, client := range clients {
					if !slices.Contains(client.AllowedCorsOrigins, origin) {
						t.Errorf("%s does not list %s", client.ClientId, origin)
					}
				}
			}
		})
	}
	group.Wait()
	requireIndexMatchesRecords(t, store)
}
