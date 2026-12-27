// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// withResources gives the pipeline the API scopes s1, s2, s3, shared and alone
// and the API resources urn:r1 to urn:r3 with the scopes listed for them.
func withResources(scopes map[string][]string) func(*integration_common.WicketPipeline) {
	return func(p *integration_common.WicketPipeline) {
		for _, name := range []string{"s1", "s2", "s3", "shared", "alone"} {
			scope := storage_models.NewApiScope()
			scope.Name = name
			p.ApiScopes = append(p.ApiScopes, scope)
			p.Clients[0].AllowedScopes = append(p.Clients[0].AllowedScopes, name)
		}
		for _, name := range []string{"urn:r1", "urn:r2", "urn:r3"} {
			resource := storage_models.NewApiResource()
			resource.Name = name
			resource.Scopes = scopes[name]
			p.ApiResources = append(p.ApiResources, resource)
		}
	}
}

// separateResources are three API resources without a common scope.
var separateResources = map[string][]string{"urn:r1": {"s1"}, "urn:r2": {"s2"}, "urn:r3": {"s3"}}

// issued is a successful token response.
type issued struct {
	audience, scopes []string
	refreshToken     string
}

func (f *redemptionFixture) token(t *testing.T, form url.Values) (int, string) {
	t.Helper()
	form.Set("client_id", "client1")
	form.Set("client_secret", "secret")
	return f.post(t, integration_common.TokenEndpoint, form)
}

func (f *redemptionFixture) requireIssued(t *testing.T, form url.Values) issued {
	t.Helper()
	status, body := f.token(t, form)
	require.Equal(t, http.StatusOK, status, "token: %s", body)
	token, err := jwt.ParseInsecure([]byte(gjson.Get(body, "access_token").String()))
	require.NoError(t, err)
	audience, _ := token.Audience()
	slices.Sort(audience)
	var claim any
	require.NoError(t, token.Get("scope", &claim))
	var scopes []string
	switch values := claim.(type) {
	case string:
		scopes = strings.Fields(values)
	case []any:
		for _, value := range values {
			scopes = append(scopes, value.(string))
		}
	}
	slices.Sort(scopes)
	return issued{audience: audience, scopes: scopes, refreshToken: gjson.Get(body, "refresh_token").String()}
}

func (f *redemptionFixture) requireTokenRequestError(t *testing.T, form url.Values, want string) {
	t.Helper()
	status, body := f.token(t, form)
	require.Equal(t, http.StatusBadRequest, status, "token: %s", body)
	require.Equal(t, want, gjson.Get(body, "error").String())
}

func redemption(id string, resources ...string) url.Values {
	form := url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {id}}
	if len(resources) > 0 {
		form["resource"] = resources
	}
	return form
}

func renewal(refreshToken string, resources ...string) url.Values {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if len(resources) > 0 {
		form["resource"] = resources
	}
	return form
}

func resourceParameters(resources ...string) url.Values {
	return url.Values{"resource": resources}
}

func TestApprovedScopesLimitTokens(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))

	id := f.accepted(t, "openid s1 s2 offline_access", nil)
	require.NoError(t, f.approve(id, "openid", "s1", "offline_access"))
	first := f.requireIssued(t, redemption(id))
	require.Equal(t, []string{"offline_access", "openid", "s1"}, first.scopes)
	require.Equal(t, []string{"urn:r1"}, first.audience)
	require.NotEmpty(t, first.refreshToken)
	wider := renewal(first.refreshToken)
	wider.Set("scope", "openid s1 s2 offline_access")
	f.requireTokenRequestError(t, wider, "invalid_scope")
	require.Equal(t, first.scopes, f.requireIssued(t, renewal(first.refreshToken)).scopes, "a refresh cannot widen the approval")

	id = f.accepted(t, "openid s1 s2 offline_access", nil)
	require.NoError(t, f.approve(id, "openid", "s2"))
	online := f.requireIssued(t, redemption(id))
	require.Equal(t, []string{"openid", "s2"}, online.scopes)
	require.Empty(t, online.refreshToken, "offline_access was not approved")
}

func TestApprovedScopesKeepReachableResources(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 s2 offline_access", resourceParameters("urn:r1", "urn:r2"))
	require.NoError(t, f.approve(id, "openid", "s1", "offline_access"))

	f.requireTokenRequestError(t, redemption(id, "urn:r2"), "invalid_target")
	first := f.requireIssued(t, redemption(id))
	require.Equal(t, []string{"urn:r1"}, first.audience)
	f.requireTokenRequestError(t, renewal(first.refreshToken, "urn:r2"), "invalid_target")
	require.Equal(t, []string{"urn:r1"}, f.requireIssued(t, renewal(first.refreshToken, "urn:r1")).audience)
}

func TestApprovedIdentityScopesDropAllResources(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 offline_access", resourceParameters("urn:r1"))
	require.NoError(t, f.approve(id, "openid", "offline_access"))

	f.requireTokenRequestError(t, redemption(id, "urn:r1"), "invalid_target")
	first := f.requireIssued(t, redemption(id))
	require.NotContains(t, first.audience, "urn:r1")
	require.Empty(t, apiAudience(first.audience))
	require.Equal(t, []string{"offline_access", "openid"}, first.scopes)
	f.requireTokenRequestError(t, renewal(first.refreshToken, "urn:r1"), "invalid_target")
	require.Empty(t, apiAudience(f.requireIssued(t, renewal(first.refreshToken)).audience))
}

// apiAudience returns the API resources of audience.
func apiAudience(audience []string) []string {
	return slices.DeleteFunc(slices.Clone(audience), func(name string) bool { return !strings.HasPrefix(name, "urn:r") })
}

func TestApprovalNeverReachesUnrequestedResource(t *testing.T) {
	t.Parallel()
	f := newPingFixture(t, nil, withResources(separateResources))
	id := f.accepted(t, "openid s1", resourceParameters("urn:r1"))
	// A request accepted by an earlier version may still hold a scope that
	// belongs only to a resource it did not name.
	stored := f.stored(t, id)
	former := *stored
	former.RequestedScopes = []string{"openid", "s1", "s2"}
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &former, stored.Version))
	before := f.stored(t, id)

	require.ErrorIs(t, f.approve(id, "openid", "s2"), services.ErrBackchannelAuthenticationScopesInvalid)
	require.Equal(t, before, f.stored(t, id))
	require.NoError(t, f.approve(id, "openid", "s1"))
	f.requirePing(t, id, storage_models.BackchannelAuthenticationRequestStatusApproved)
	require.Equal(t, []string{"urn:r1"}, f.requireIssued(t, redemption(id)).audience)
	f.requireNoMorePings(t)
}

func TestApprovedStandaloneScopeHasNoAudience(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 alone offline_access", resourceParameters("urn:r1"))
	require.NoError(t, f.approve(id, "openid", "alone", "offline_access"))

	first := f.requireIssued(t, redemption(id))
	require.Equal(t, []string{"alone", "offline_access", "openid"}, first.scopes)
	require.Empty(t, apiAudience(first.audience))
	require.Empty(t, apiAudience(f.requireIssued(t, renewal(first.refreshToken)).audience))
}

// requireAudienceAfterRenewals redeems id and renews twice without naming a
// resource.
func (f *redemptionFixture) requireAudienceAfterRenewals(t *testing.T, id string, first, renewed []string) {
	t.Helper()
	response := f.requireIssued(t, redemption(id))
	require.Equal(t, first, response.audience)
	for range 2 {
		next := f.requireIssued(t, renewal(response.refreshToken))
		require.Equal(t, renewed, next.audience)
		if next.refreshToken != "" {
			response = next
		}
	}
}

func TestRefreshAfterFullApprovalStaysWithinRequestedResource(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 s2 offline_access", resourceParameters("urn:r1"))
	require.NoError(t, f.approve(id, f.stored(t, id).RequestedScopes...))
	f.requireAudienceAfterRenewals(t, id, []string{"urn:r1"}, []string{"urn:r1"})
}

func TestRefreshAfterPartialApprovalStaysWithinRequestedResources(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 s2 s3 offline_access", resourceParameters("urn:r1", "urn:r2"))
	require.ErrorIs(t, f.approve(id, "openid", "s1", "s3", "offline_access"), services.ErrBackchannelAuthenticationScopesInvalid)
	require.NoError(t, f.approve(id, "openid", "s1", "offline_access"))
	f.requireAudienceAfterRenewals(t, id, []string{"urn:r1"}, []string{"urn:r1"})
}

func TestRefreshIncludesNonIsolatedResourceOfSharedScope(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// late registers the shared scope for urn:r3 after the approval.
		late, isolated bool
		want           []string
	}{
		"shared from the start":  {want: []string{"urn:r1", "urn:r3"}},
		"shared later":           {late: true, want: []string{"urn:r1", "urn:r3"}},
		"isolated":               {isolated: true, want: []string{"urn:r1"}},
		"isolated, shared later": {late: true, isolated: true, want: []string{"urn:r1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resources := map[string][]string{"urn:r1": {"shared"}, "urn:r2": {"s2"}, "urn:r3": {"s3"}}
			if !tc.late {
				resources["urn:r3"] = []string{"s3", "shared"}
			}
			f := newRedemptionFixture(t, withResources(resources), func(p *integration_common.WicketPipeline) {
				p.ApiResources[2].RequireResourceGap = tc.isolated
			})
			id := f.accepted(t, "openid shared offline_access", resourceParameters("urn:r1"))
			require.NoError(t, f.approve(id, "openid", "shared", "offline_access"))
			first := f.requireIssued(t, redemption(id))
			require.Equal(t, []string{"urn:r1"}, first.audience)
			if tc.late {
				f.ApiResources[2].Scopes = []string{"s3", "shared"}
			}
			renewed := f.requireIssued(t, renewal(first.refreshToken))
			require.Equal(t, tc.want, renewed.audience)
			require.Equal(t, []string{"offline_access", "openid", "shared"}, renewed.scopes, "a refresh adds no scope the user did not approve")
		})
	}
}

// A host that writes a narrowed approval itself has to narrow the resources
// too.
func TestDirectStoreApprovalKeepsResources(t *testing.T) {
	t.Parallel()
	f := newRedemptionFixture(t, withResources(separateResources))
	id := f.accepted(t, "openid s1 s2", resourceParameters("urn:r1", "urn:r2"))
	stored := f.stored(t, id)
	approved := *stored
	approved.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
	approved.RequestedScopes = []string{"openid", "s1"}
	require.NoError(t, f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &approved, stored.Version))

	for range 2 {
		f.requireTokenRequestError(t, redemption(id), "invalid_target")
		require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, f.stored(t, id).Status)
	}
}
