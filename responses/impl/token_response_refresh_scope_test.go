// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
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

// updateRecorder keeps the request a refresh token service gets.
type updateRecorder struct {
	services.RefreshTokenService
	request *responses_models.RefreshTokenUpdateRequest
}

func (r *updateRecorder) UpdateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error) {
	r.request = request
	return r.RefreshTokenService.UpdateRefreshToken(ctx, request)
}

// The refresh token service gets no access token when there is none to save:
// nothing was saved yet and the new one lacks an authorized scope.
func TestRefreshTokenServiceGetsNoTokenThatLacksAScope(t *testing.T) {
	for name, tt := range map[string]struct {
		saved, narrowed, want bool
	}{
		"first token":                {false, false, true},
		"first token, scope missing": {false, true, false},
		"later token, scope missing": {true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSavedFixture(savedSetup{update: true})
			recorder := &updateRecorder{RefreshTokenService: f.generator.refreshTokenService}
			f.generator.refreshTokenService = recorder
			token := f.validated.RefreshToken
			token.AuthorizedScopes = []string{"orders.read", "orders.write", "offline_access"}
			if !tt.saved {
				token.AccessTokens = map[string]*storage_models.Token{}
			}
			if tt.narrowed {
				f.validated.RequestedScopes = []string{"orders.read"}
			}
			_, err := f.refresh()
			require.NoError(t, err)
			require.True(t, recorder.request.MustUpdate)
			require.Equal(t, tt.want, recorder.request.AccessToken != nil)
			require.Len(t, token.AccessTokens, map[bool]int{false: 0, true: 1}[tt.want])
		})
	}
}
