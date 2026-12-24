// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// aliceHint resolves every login hint to alice with all her claims.
type aliceHint struct{}

func (aliceHint) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	validation.Subject = alice()
	return nil
}

// newCibaScene is newScene with a CIBA request store the test can reach.
func newCibaScene(t *testing.T, unscoped bool) (*scene, storage.BackchannelAuthenticationRequestStore) {
	t.Helper()
	requests := storage_memory.NewMemoryBackchannelAuthenticationRequestStore()
	return newScene(t, setup{unscoped: unscoped, configure: func(f *scene) {
		f.BackchannelAuthenticationUserValidator = aliceHint{}
		f.Root.ServerConfig().SetBackchannelAuthenticationRequestStore(requests)
	}}), requests
}

// cibaFlow opens a CIBA request for scope, approves it in the store as the
// authentication device of the host would, and redeems it.
func (f *scene) cibaFlow(t *testing.T, requests storage.BackchannelAuthenticationRequestStore, scope string) answer {
	t.Helper()
	opened := f.post(t, integration_common.BackchannelAuthenticationEndpoint, cibaClient, url.Values{"scope": {scope}, "login_hint": {"alice"}})
	require.Equal(t, http.StatusOK, opened.status, opened.body)
	id := opened.get("auth_req_id")
	stored, err := requests.FindBackchannelAuthenticationRequest(t.Context(), id)
	require.NoError(t, err)
	approved := *stored
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	require.NoError(t, requests.UpdateBackchannelAuthenticationRequest(t.Context(), id, &approved, stored.Version))
	return f.granted(t, cibaClient, "grant_type", wicket.GrantTypeBackchannelAuthentication, "auth_req_id", id)
}

func TestCibaTokensCarryRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		unscoped bool
		scope    string
		access   []string
		identity []string
	}{
		"nothing registered": {scope: "openid plain.read offline_access"},
		"role on the api":    {scope: "openid orders.read offline_access", access: []string{"role"}},
		"email for identity": {scope: "openid email plain.read offline_access", identity: []string{"email"}},
		"unscoped":           {unscoped: true, scope: "openid plain.read offline_access", access: unregistered, identity: unregistered},
	} {
		for updating, update := range map[string]bool{"saved": false, "reassembled": true} {
			t.Run(name+"/"+updating, func(t *testing.T) {
				t.Parallel()
				f, requests := newCibaScene(t, tc.unscoped)
				f.client(cibaClient).UpdateAccessTokenClaimsOnRefresh = update
				got := f.cibaFlow(t, requests, tc.scope)
				for range 2 {
					requireAccessToken(t, got.get("access_token"), tc.access...)
					requireIdentityToken(t, got.get("id_token"), tc.identity...)
					got = f.redeem(t, cibaClient, got.get("refresh_token"))
				}
			})
		}
	}
}
