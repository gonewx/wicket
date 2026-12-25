// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"testing"

	"github.com/gonewx/wicket/storage/models"
)

// Introspection relies on it: a disabled API resource still counts as
// isolated.
func TestFindApiResourcesByNameReturnsDisabledResources(t *testing.T) {
	t.Parallel()
	var registered []*models.ApiResource
	for name, enabled := range map[string]bool{"enabled": true, "disabled": false, "other": true} {
		api := models.NewApiResource()
		api.Name = name
		api.Enabled = enabled
		api.RequireResourceGap = true
		registered = append(registered, api)
	}
	store, err := NewMemoryResourcesStore(nil, registered, nil)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	found, err := store.FindApiResourcesByName(context.Background(), []string{"disabled", "enabled", "missing"})
	if err != nil {
		t.Fatalf("FindApiResourcesByName: %v", err)
	}
	got := map[string]bool{}
	for _, api := range found {
		if !api.RequireResourceGap {
			t.Fatalf("%s lost RequireResourceGap", api.Name)
		}
		got[api.Name] = api.Enabled
	}
	if len(found) != 2 || got["enabled"] != true || got["disabled"] != false || len(got) != 2 {
		t.Fatalf("found %v, want the enabled and the disabled API resource", got)
	}
}
