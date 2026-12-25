// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// switchedProfile answers IsActive for user 123 as the test sets it, refuses
// everybody else, and notes who asked.
type switchedProfile struct {
	services.ProfileService

	mu       sync.Mutex
	disabled bool
	callers  []string
}

func (p *switchedProfile) IsActive(ctx *models_contexts.IsActiveContext) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.callers = append(p.callers, ctx.Caller)
	sub := ctx.Subject.FindFirst(wicket.JwtClaimTypesSubject)
	ctx.IsActive = !p.disabled && sub != nil && sub.Value == "123"
}

func (p *switchedProfile) disable(disabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.disabled = disabled
}

func (p *switchedProfile) takeCallers() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	callers := p.callers
	p.callers = nil
	return callers
}

// withReferenceTokens has client1 obtain reference tokens and returns the
// store they are written to. The configure hook goes to newRedemptionFixture.
func withReferenceTokens() (*storage_impl.ReferenceTokenStore, func(*integration_common.WicketPipeline)) {
	store := storage_impl.NewReferenceTokenStore()
	return store, func(p *integration_common.WicketPipeline) {
		p.Root.ServerConfig().SetReferenceTokenStore(store)
		p.Clients[0].AccessTokenType = wicket.AccessTokenTypeReference
	}
}

// requireNoReferenceTokens checks that store holds no token of user 123.
func requireNoReferenceTokens(t *testing.T, store *storage_impl.ReferenceTokenStore) {
	t.Helper()
	count, err := store.RemoveReferenceTokensBySubject(context.Background(), "123")
	require.NoError(t, err)
	require.Zero(t, count, "reference tokens stored by a refused redemption")
}

// Derived from: OpenID Connect CIBA Core 1.0, section 11, and RFC 6749,
// section 5.2. A user disabled after approving a request obtains nothing for
// it. The refusal does not spend the request, so an account that is enabled
// again before the request expires can still redeem it, once.
func TestBackchannelRedemptionOfADisabledUserIsRefused(t *testing.T) {
	reference, configure := withReferenceTokens()
	f := newRedemptionFixture(t, configure)
	profile := &switchedProfile{ProfileService: f.Profile}
	f.Profile = profile
	id := f.approved(t, "openid scope1 offline_access")
	approved := *f.stored(t, id)
	refreshTokens := f.refresh.stored.Load()
	profile.takeCallers()

	profile.disable(true)
	status, body := f.redeem(t, id)
	requireInvalidGrant(t, status, body)
	requireNoTokens(t, body)
	require.Empty(t, gjson.Get(body, "error_description").String())
	require.Equal(t, []string{"BackchannelAuthenticationValidation"}, profile.takeCallers())
	require.Equal(t, refreshTokens, f.refresh.stored.Load(), "refresh tokens stored by the refused redemption")
	requireNoReferenceTokens(t, reference)
	require.Equal(t, approved, *f.stored(t, id), "the request after the refused redemption")

	profile.disable(false)
	status, body = f.redeem(t, id)
	require.Equal(t, http.StatusOK, status, "redemption: %s", body)
	for _, field := range []string{"access_token", "refresh_token", "id_token"} {
		require.NotEmpty(t, gjson.Get(body, field).String(), "%s: %s", field, body)
	}
	require.Equal(t, refreshTokens+1, f.refresh.stored.Load())
	require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusConsumed, f.stored(t, id).Status)

	status, body = f.redeem(t, id)
	requireInvalidGrant(t, status, body)
	requireNoTokens(t, body)
}
