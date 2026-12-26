// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"slices"
	"strings"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// keyedCache is a cache that remembers the keys it was called with.
type keyedCache struct {
	values map[string][]byte
	keys   []string
}

func (c *keyedCache) Get(key string) ([]byte, error) {
	c.keys = append(c.keys, key)
	return c.values[key], nil
}

func (c *keyedCache) Set(key string, value []byte, _ *services.DistributedCacheEntryOptions) error {
	c.keys = append(c.keys, key)
	c.values[key] = value
	return nil
}

func (c *keyedCache) Remove(key string) error {
	c.keys = append(c.keys, key)
	delete(c.values, key)
	return nil
}

type throttlingClock struct{ at time.Time }

func (c *throttlingClock) Now() time.Time { return c.at }

// The cache learns no device code, and the polls of one device code are still
// told apart from those of another.
func TestDeviceThrottlingKeyHoldsNoDeviceCode(t *testing.T) {
	client := storage_models.NewClient()
	client.ClientId = "device"
	client.Enabled = true
	clients, err := storage_memory.NewMemoryClientStore([]*storage_models.Client{client})
	if err != nil {
		t.Fatal(err)
	}
	cache := &keyedCache{values: map[string][]byte{}}
	clock := &throttlingClock{at: time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)}
	service := NewDistributedDeviceFlowThrottlingService(cache, clients, clock, config_options.NewWicketOptions())
	details := &storage_models.DeviceCode{ClientId: client.ClientId, Lifetime: 300}
	const first, second = "first-device-code", "second-device-code"

	for i, step := range []struct {
		wait time.Duration
		code string
		slow bool
	}{
		{0, first, false},
		{time.Second, first, true},
		{0, second, false},
		{4 * time.Second, first, true},
		{5 * time.Second, first, false},
		{0, second, false},
	} {
		clock.at = clock.at.Add(step.wait)
		slow, err := service.ShouldSlowDown(t.Context(), step.code, details)
		if err != nil {
			t.Fatal(err)
		}
		if slow != step.slow {
			t.Errorf("poll %d of %s: slow down %t, want %t", i, step.code, slow, step.slow)
		}
	}

	slices.Sort(cache.keys)
	want := []string{
		KeyPrefix + storage.HandleKey(storage.HandleKindDeviceCode, first),
		KeyPrefix + storage.HandleKey(storage.HandleKindDeviceCode, second),
	}
	slices.Sort(want)
	if got := slices.Compact(cache.keys); !slices.Equal(got, want) {
		t.Errorf("cache keys %q, want %q", got, want)
	}
	for _, key := range cache.keys {
		if strings.Contains(key, first) || strings.Contains(key, second) {
			t.Errorf("the cache key %q holds a device code", key)
		}
	}
}
