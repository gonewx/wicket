// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	// grantCodeClient redeems authorization codes; grantDeviceClient
	// redeems device codes. Both issue reference access tokens, so that
	// nothing but the identity token is signed when they redeem a grant.
	grantCodeClient   = "grant.openid.code"
	grantDeviceClient = "grant.openid.device"
	grantRedirectUri  = "https://client.example/callback"
	grantScope        = "openid api1 offline_access"
)

func grantClient(id string, grantTypes []string) *storage_models.Client {
	c := storage_models.NewClient()
	c.ClientId = id
	clientSecret := storage_models.NewSecret()
	clientSecret.Value = utils.Sha256(secret)
	c.ClientSecrets = []*storage_models.Secret{clientSecret}
	if err := c.SetAllowedGrantTypes(grantTypes); err != nil {
		panic(err)
	}
	c.AllowedScopes = []string{wicket.StandardScopesOpenId, "api1"}
	c.AllowOfflineAccess = true
	c.AccessTokenType = wicket.AccessTokenTypeReference
	return c
}

func grantClients() []*storage_models.Client {
	code := grantClient(grantCodeClient, wicket.GrantTypesCode)
	code.RedirectUris = []string{grantRedirectUri}
	code.RequirePkce = false
	code.RequireConsent = false
	return []*storage_models.Client{code, grantClient(grantDeviceClient, wicket.GrantTypesDeviceFlow)}
}

type grantFixture struct {
	*idTokenFixture
}

// newGrantFixture starts the identity token fixture with the code and device
// clients added.
func newGrantFixture(t *testing.T) *grantFixture {
	t.Helper()
	counting := &countingStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
	f := &idTokenFixture{fixture: newFixture(t, counting, nil, grantClients()...), counting: counting}
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId())
	for i, store := range f.SigningCredentialStores {
		wrapped := &failingSigningStore{SigningCredentialStore: store}
		f.SigningCredentialStores[i] = wrapped
		f.signing = append(f.signing, wrapped)
	}
	require.NoError(t, f.Login("bob"))
	return &grantFixture{idTokenFixture: f}
}

// authorizationCode runs the authorize endpoint for the code client and
// returns the code.
func (f *grantFixture) authorizationCode(t *testing.T) string {
	t.Helper()
	authorization := f.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId:     grantCodeClient,
		ResponseType: "code",
		Scope:        grantScope,
		RedirectUri:  grantRedirectUri,
		State:        "state",
		Nonce:        "nonce",
	})
	require.NotNil(t, authorization)
	require.NotEmpty(t, authorization.Code())
	return authorization.Code()
}

func (f *grantFixture) redeemCode(t *testing.T, code string) (int, string) {
	t.Helper()
	return f.post(t, url.Values{
		"grant_type":    {wicket.GrantTypeAuthorizationCode},
		"client_id":     {grantCodeClient},
		"client_secret": {secret},
		"code":          {code},
		"redirect_uri":  {grantRedirectUri},
	})
}

// approvedDeviceCode asks the device authorization endpoint for codes of the
// device client, approves the user code for bob and returns the device code.
func (f *grantFixture) approvedDeviceCode(t *testing.T) string {
	t.Helper()
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.DeviceAuthorization, url.Values{
		"client_id":     {grantDeviceClient},
		"client_secret": {secret},
		"scope":         {grantScope},
	})
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "device authorization: %s", body)
	deviceCode := gjson.GetBytes(body, "device_code").String()
	userCode := gjson.GetBytes(body, "user_code").String()
	require.NotEmpty(t, deviceCode, "device authorization: %s", body)
	require.NotEmpty(t, userCode, "device authorization: %s", body)

	principal, err := models.NewLocalUser(models.WithLocalUserSubjectId("1")).CreatePrincipal()
	require.NoError(t, err)
	scope := f.Root.CreateScope()
	defer func() { _ = scope.Close() }()
	interaction := godi.GetRequired[services.DeviceFlowInteractionService](scope)
	require.NoError(t, interaction.Approve(context.Background(), userCode, principal, "", []string{wicket.StandardScopesOpenId, "api1", wicket.StandardScopesOfflineAccess}))
	return deviceCode
}

func (f *grantFixture) redeemDeviceCode(t *testing.T, deviceCode string) (int, string) {
	t.Helper()
	return f.post(t, url.Values{
		"grant_type":    {wicket.GrantTypeDeviceCode},
		"client_id":     {grantDeviceClient},
		"client_secret": {secret},
		"device_code":   {deviceCode},
	})
}

// An authorization code or device code redemption whose identity token
// cannot be signed is answered with a server error and stores no refresh
// token: the client never receives one. Once signing works again a fresh
// grant is answered with an identity token and a stored refresh token.
func TestGrantIdTokenFailureStoresNoRefreshToken(t *testing.T) {
	cases := map[string]struct {
		grant  func(f *grantFixture, t *testing.T) string
		redeem func(f *grantFixture, t *testing.T, grant string) (int, string)
	}{
		"authorization code": {
			grant:  (*grantFixture).authorizationCode,
			redeem: (*grantFixture).redeemCode,
		},
		"device code": {
			grant:  (*grantFixture).approvedDeviceCode,
			redeem: (*grantFixture).redeemDeviceCode,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newGrantFixture(t)
			grant := tc.grant(f, t)
			countBefore := f.count(t)

			f.failSigning(true)
			status, body := tc.redeem(f, t, grant)
			f.failSigning(false)
			// A handler error that is not a protocol error reaches the
			// hosting middleware, which answers it with a fixed 500.
			require.Equal(t, http.StatusInternalServerError, status, "redemption: %s", body)
			require.Equal(t, "Internal Server Error\n", body)
			for _, field := range []string{"access_token", "refresh_token", "id_token"} {
				require.Empty(t, gjson.Get(body, field).String(), "the failed redemption answered %s: %s", field, body)
			}
			require.Equal(t, countBefore, f.count(t), "a failed identity token left a stored refresh token")

			status, body = tc.redeem(f, t, tc.grant(f, t))
			require.Equal(t, http.StatusOK, status, "redemption: %s", body)
			require.NotEmpty(t, gjson.Get(body, "access_token").String(), "no access token: %s", body)
			f.requireIdToken(t, body)
			refresh := gjson.Get(body, "refresh_token").String()
			require.NotEmpty(t, refresh, "no refresh token: %s", body)
			require.Equal(t, countBefore+1, f.count(t))
			f.record(t, refresh)
		})
	}
}
