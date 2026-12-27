// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"testing"

	"github.com/stretchr/testify/require"

	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// The host added the audience billing to the saved token of orders. A refresh
// that only selects orders keeps it; one that leaves billing.read out drops
// it.
func TestRefreshDropsAudiencesOnlyWithTheirScopes(t *testing.T) {
	for name, tt := range map[string]struct {
		scopes []string
		want   []string
	}{
		"resource selected": {nil, []string{"orders", "billing", "https://host.example"}},
		"scope left out":    {[]string{"orders.read"}, []string{"orders", "https://host.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSavedFixture(savedSetup{})
			billing := storage_models.NewApiResource()
			billing.Name, billing.Scopes = "billing", []string{"billing.read"}
			resources, err := storage_memory.NewMemoryResourcesStore(nil, []*storage_models.ApiResource{f.api, billing}, nil)
			require.NoError(t, err)
			f.generator.resources = resources
			f.saved.Audiences = []string{"orders", "billing", "https://host.example"}
			f.validated.RefreshToken.AuthorizedScopes = []string{"orders.read", "billing.read", "offline_access"}
			f.validated.RequestedScopes = tt.scopes

			_, err = f.refresh()
			require.NoError(t, err)
			require.Equal(t, tt.want, f.issued.last().Audiences)
			require.Equal(t, []string{"orders", "billing", "https://host.example"}, f.saved.Audiences, "the saved token changed")
		})
	}
}
