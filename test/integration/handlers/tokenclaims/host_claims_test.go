// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/services"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// hostClaims is a host's claims service: it releases sub and the named
// claims, or fails.
type hostClaims struct {
	released    []string
	accessErr   error
	identityErr error
}

func (h *hostClaims) release(subject *claims.ClaimsPrincipal) []*claims.Claim {
	out := subject.FindAll("sub")
	for _, name := range h.released {
		out = append(out, subject.FindAll(name)...)
	}
	return out
}

func (h *hostClaims) GetIdentityTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ bool, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return h.release(subject), h.identityErr
}

func (h *hostClaims) GetAccessTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return h.release(subject), h.accessErr
}

func TestHostClaimsServiceReleasesFurtherClaims(t *testing.T) {
	t.Parallel()

	host := &hostClaims{released: []string{"department"}}
	f := newScene(t, setup{hostClaims: host})
	f.signInGrant(alice(newClaim("department", "sales")))
	issued := f.password(t, "plain.read offline_access")
	require.Equal(t, "sales", payload(t, issued.get("access_token"))["department"])
	require.Equal(t, "sales", payload(t, f.redeem(t, serviceClient, issued.get("refresh_token")).get("access_token"))["department"])

	host.released = nil
	require.NotContains(t, payload(t, f.redeem(t, serviceClient, issued.get("refresh_token")).get("access_token")), "department")
	host.released = []string{"department", "email"}
	got := payload(t, f.redeem(t, serviceClient, issued.get("refresh_token")).get("access_token"))
	require.Equal(t, "sales", got["department"])
	require.NotContains(t, got, "email", "the saved claims hold no email")
}

func requireServerError(t *testing.T, got answer) {
	t.Helper()
	require.Equal(t, http.StatusInternalServerError, got.status)
	require.Equal(t, "Internal Server Error\n", got.body)
}

func TestClaimsFailureAtTheTokenEndpoint(t *testing.T) {
	t.Parallel()

	failure := errors.New("directory unavailable")
	for name, host := range map[string]*hostClaims{"access token": {accessErr: failure}, "identity token": {identityErr: failure}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newScene(t, setup{hostClaims: &hostClaims{}})
			const scope = "openid plain.read offline_access"
			refresh := f.codeFlow(t, scope).get("refresh_token")
			before, stored := f.stored(t, refresh), f.refreshTokens.stored
			code := f.authorize(t, codeClient, "code", scope, nil).code
			device := f.post(t, integration_common.DeviceAuthorization, deviceClient, url.Values{"scope": {scope}})
			require.Equal(t, http.StatusOK, device.status, device.body)
			container := f.Root.CreateScope()
			defer func() { _ = container.Close() }()
			require.NoError(t, godi.GetRequired[services.DeviceFlowInteractionService](container).Approve(t.Context(), device.get("user_code"), alice(), "", []string{"openid", "plain.read", "offline_access"}))

			f.hostClaims = host
			requireServerError(t, f.token(t, codeClient, "grant_type", "authorization_code", "code", code, "redirect_uri", redirectUri))
			requireServerError(t, f.token(t, deviceClient, "grant_type", wicket.GrantTypeDeviceCode, "device_code", device.get("device_code")))
			if host.accessErr != nil {
				requireServerError(t, f.token(t, serviceClient, "grant_type", exchangeGrant, "scope", "plain.read offline_access"))
			}
			requireServerError(t, f.token(t, codeClient, "grant_type", "refresh_token", "refresh_token", refresh))
			require.Equal(t, stored, f.refreshTokens.stored, "no refresh token is stored")
			require.Equal(t, before, f.stored(t, refresh))
		})
	}
}

func TestStandardTokenErrorOfTheClaimsServiceIsAnswered(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{hostClaims: &hostClaims{accessErr: fmt.Errorf("account locked: %w", wicket.TokenErrorsInvalidGrant)}})
	got := f.token(t, serviceClient, "grant_type", "password", "username", "alice", "password", "alice", "scope", "plain.read")
	require.Equal(t, http.StatusBadRequest, got.status, got.body)
	require.Equal(t, "invalid_grant", got.get("error"))
	require.NotContains(t, got.body, "account locked")
}

// A reference access token stored before the identity token fails is not
// removed; its handle was never handed out.
func TestReferenceTokenStaysWhenTheIdentityTokenFails(t *testing.T) {
	t.Parallel()

	f := newScene(t, setup{hostClaims: &hostClaims{identityErr: errors.New("directory unavailable")}})
	f.client(codeClient).AccessTokenType = wicket.AccessTokenTypeReference
	require.NoError(t, f.LoginWithPrincipal(alice()))
	code := f.authorize(t, codeClient, "code", "openid plain.read", nil).code
	requireServerError(t, f.token(t, codeClient, "grant_type", "authorization_code", "code", code, "redirect_uri", redirectUri))
	kept, err := f.referenceTokens.RemoveReferenceTokensByClient(t.Context(), codeClient)
	require.NoError(t, err)
	require.Equal(t, 1, kept)
}

func TestClaimsFailureAtTheAuthorizeEndpointShowsTheErrorPage(t *testing.T) {
	t.Parallel()

	failure := errors.New("directory unavailable")
	for client, responseType := range map[string]string{implicitClient: "id_token token", hybridClient: "code id_token token"} {
		for name, host := range map[string]*hostClaims{"access token": {accessErr: failure}, "identity token": {identityErr: failure}} {
			t.Run(responseType+"/"+name, func(t *testing.T) {
				t.Parallel()
				f := newScene(t, setup{hostClaims: host})
				require.NoError(t, f.LoginWithPrincipal(alice()))
				require.Nil(t, f.RequestAuthorizationEndpoint(authorizeRequest(client, responseType, "openid plain.read")), "nothing is sent to the client")
				require.True(t, f.ErrorWasCalled)
				require.NotContains(t, f.ErrorMessage.ErrorDescription, failure.Error())
			})
		}
	}
}
