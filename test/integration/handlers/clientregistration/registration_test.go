// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientregistration"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

// reply is a response of the host, its body decoded when it is JSON.
type reply struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (r reply) field(name string) any { return r.body[name] }

func (r reply) text(name string) string {
	value, _ := r.body[name].(string)
	return value
}

func send(t *testing.T, host *integration_common.ClientRegistrationHost, request *http.Request) reply {
	t.Helper()
	client := &http.Client{
		Transport: host.TestServer.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	r := reply{status: response.StatusCode, header: response.Header, raw: string(raw)}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		require.NoError(t, json.Unmarshal(raw, &r.body), string(raw))
	}
	return r
}

// register posts metadata to the client registration endpoint, with the
// initial access token when it is not empty.
func register(t *testing.T, host *integration_common.ClientRegistrationHost, metadata string, initialAccessToken string) reply {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsClientRegistration, strings.NewReader(metadata))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/json")
	if initialAccessToken != "" {
		request.Header.Set("Authorization", "Bearer "+initialAccessToken)
	}
	return send(t, host, request)
}

func requireStoredNothing(t *testing.T, host *integration_common.ClientRegistrationHost, clientId string) {
	t.Helper()
	if clientId == "" {
		return
	}
	_, err := host.Store.FindClientRegistration(context.Background(), clientId)
	require.Error(t, err)
}

func TestOpenRegistration(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})

	r := register(t, host, `{"redirect_uris":["https://app.example/cb"],"client_name":"A","scope":"openid api"}`, "")
	require.Equal(t, http.StatusCreated, r.status, r.raw)
	require.Equal(t, "no-store", r.header.Get("Cache-Control"))
	require.Equal(t, "no-cache", r.header.Get("Pragma"))

	clientId := r.text("client_id")
	secret := r.text("client_secret")
	accessToken := r.text("registration_access_token")
	require.NotEmpty(t, clientId)
	require.NotEmpty(t, secret)
	require.NotEmpty(t, accessToken)
	require.Equal(t, float64(0), r.field("client_secret_expires_at"))
	require.Equal(t, "client_secret_basic", r.field("token_endpoint_auth_method"))
	require.Equal(t, host.TestServer.URL+"/connect/register?client_id="+url.QueryEscape(clientId), r.field("registration_client_uri"))

	// The registered client is served by the host's client store, through
	// the validating decorator, with the secret hashed.
	client, err := host.ClientStore(t).FindClientById(context.Background(), clientId)
	require.NoError(t, err)
	require.Equal(t, clientId, client.ClientId)
	require.Equal(t, []string{"https://app.example/cb"}, client.RedirectUris)
	require.Equal(t, "A", client.ClientName)
	require.Len(t, client.ClientSecrets, 1)
	require.Equal(t, utils.Sha256(secret), client.ClientSecrets[0].Value)
	require.NotContains(t, client.ClientSecrets[0].Value, secret)

	registration, err := host.Store.FindClientRegistration(context.Background(), clientId)
	require.NoError(t, err)
	require.Equal(t, clientregistration.RegistrationAccessTokenDigest(accessToken), registration.RegistrationAccessTokenDigest)
	sum := sha256.Sum256([]byte(accessToken))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), registration.RegistrationAccessTokenDigest)
	require.Equal(t, float64(registration.RegistrationTime.Unix()), r.field("client_id_issued_at"))

	// Registration is insert-only: two registrations make two clients.
	again := register(t, host, `{"redirect_uris":["https://app.example/cb"],"client_name":"A"}`, "")
	require.Equal(t, http.StatusCreated, again.status, again.raw)
	require.NotEqual(t, clientId, again.text("client_id"))
}

func TestRegistrationRequiresTheInitialAccessToken(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		Registration: clientregistration.Options{
			Admission: clientregistration.RequireInitialAccessToken(func(_ context.Context, token string) (bool, error) {
				return token == "initial-token", nil
			}),
		},
	})
	metadata := `{"grant_types":["client_credentials"]}`

	missing := register(t, host, metadata, "")
	require.Equal(t, http.StatusUnauthorized, missing.status, missing.raw)
	require.Equal(t, "Bearer", missing.header.Get("WWW-Authenticate"))

	invalid := register(t, host, metadata, "other-token")
	require.Equal(t, http.StatusUnauthorized, invalid.status, invalid.raw)
	require.Equal(t, `Bearer error="invalid_token"`, invalid.header.Get("WWW-Authenticate"))

	admitted := register(t, host, metadata, "initial-token")
	require.Equal(t, http.StatusCreated, admitted.status, admitted.raw)
}

func TestRegistrationRefusesInvalidMetadata(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})

	tests := map[string]struct {
		metadata string
		code     string
	}{
		"relative redirect uri":  {metadata: `{"redirect_uris":["/cb"]}`, code: "invalid_redirect_uri"},
		"redirect uri fragment":  {metadata: `{"redirect_uris":["https://app.example/cb#x"]}`, code: "invalid_redirect_uri"},
		"password grant":         {metadata: `{"grant_types":["password"]}`, code: "invalid_client_metadata"},
		"dpop not enabled":       {metadata: `{"grant_types":["client_credentials"],"dpop_bound_access_tokens":true}`, code: "invalid_client_metadata"},
		"pushed auth not enable": {metadata: `{"redirect_uris":["https://app.example/cb"],"require_pushed_authorization_requests":true}`, code: "invalid_client_metadata"},
		"scope not allowed":      {metadata: `{"grant_types":["client_credentials"],"scope":"admin"}`, code: "invalid_client_metadata"},
		"software statement":     {metadata: `{"grant_types":["client_credentials"],"software_statement":"a.b.c"}`, code: "unapproved_software_statement"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := register(t, host, tc.metadata, "")
			require.Equal(t, http.StatusBadRequest, r.status, r.raw)
			require.Equal(t, tc.code, r.field("error"), r.raw)
			require.NotEmpty(t, r.text("error_description"))
		})
	}
}

// enableHighSecurityProfile declares the high security profile with the
// features it requires.
func enableHighSecurityProfile(cfg *di.ServerConfig) {
	cfg.EnableHighSecurityProfile()
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	cfg.SetReplayRegistry(replay.NewMemoryRegistry())
	cfg.EnableDPoP(dpop.Options{})
	cfg.EnablePrivateKeyJwt(clientassertion.Options{})
}

func TestRegistrationUnderTheHighSecurityProfile(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{Declare: enableHighSecurityProfile})

	conflicting := register(t, host, `{"token_endpoint_auth_method":"client_secret_basic","dpop_bound_access_tokens":true,"redirect_uris":["https://app.example/cb"]}`, "")
	require.Equal(t, http.StatusBadRequest, conflicting.status, conflicting.raw)
	require.Equal(t, "invalid_client_metadata", conflicting.field("error"))

	compliant := register(t, host, `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},"dpop_bound_access_tokens":true,
		"require_pushed_authorization_requests":true,"redirect_uris":["https://app.example/cb"]}`, "")
	require.Equal(t, http.StatusCreated, compliant.status, compliant.raw)
	// The registered client passes the host's own read path, which checks
	// it against the profile again.
	client, err := host.ClientStore(t).FindClientById(context.Background(), compliant.text("client_id"))
	require.NoError(t, err)
	require.True(t, client.RequireDPoP)
}

func TestRegisteredClientIsUsableAtOnce(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})

	t.Run("a client credentials client redeems its secret at the token endpoint", func(t *testing.T) {
		t.Parallel()
		registered := register(t, host, `{"grant_types":["client_credentials"],"scope":"api"}`, "")
		require.Equal(t, http.StatusCreated, registered.status, registered.raw)

		form := url.Values{"grant_type": {"client_credentials"}, "scope": {integration_common.ClientRegistrationHostApiScope}}
		request, err := http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(url.QueryEscape(registered.text("client_id")), url.QueryEscape(registered.text("client_secret")))
		token := send(t, host, request)
		require.Equal(t, http.StatusOK, token.status, token.raw)
		require.NotEmpty(t, token.text("access_token"))

		// A wrong secret is refused, so the success above is the secret's.
		request, err = http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(url.QueryEscape(registered.text("client_id")), "wrong")
		refused := send(t, host, request)
		require.Equal(t, http.StatusUnauthorized, refused.status, refused.raw)
		require.Equal(t, "invalid_client", refused.field("error"))
	})

	t.Run("the authorize endpoint accepts the redirect uri of a registered client", func(t *testing.T) {
		t.Parallel()
		registered := register(t, host, `{"redirect_uris":["https://app.example/cb"],"scope":"openid"}`, "")
		require.Equal(t, http.StatusCreated, registered.status, registered.raw)

		verifier := strings.Repeat("v", 43)
		sum := sha256.Sum256([]byte(verifier))
		query := url.Values{
			"client_id":             {registered.text("client_id")},
			"redirect_uri":          {"https://app.example/cb"},
			"response_type":         {"code"},
			"scope":                 {"openid"},
			"state":                 {"state"},
			"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
			"code_challenge_method": {"S256"},
		}
		request, err := http.NewRequest(http.MethodGet, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsAuthorize+"?"+query.Encode(), nil)
		require.NoError(t, err)
		r := send(t, host, request)
		require.Truef(t, r.status == http.StatusFound || r.status == http.StatusSeeOther, "status = %d: %s", r.status, r.raw)
		location, err := url.Parse(r.header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, wicket.UIConstantsDefaultRoutePathsLogin, location.Path, "the request was not sent to the login page: %s", location)

		// An unregistered redirect uri goes to the error page instead, so
		// the login redirect above means the client and redirect uri were
		// accepted.
		query.Set("redirect_uri", "https://other.example/cb")
		request, err = http.NewRequest(http.MethodGet, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsAuthorize+"?"+query.Encode(), nil)
		require.NoError(t, err)
		refused := send(t, host, request)
		refusedLocation, err := url.Parse(refused.header.Get("Location"))
		require.NoError(t, err)
		require.NotEqual(t, wicket.UIConstantsDefaultRoutePathsLogin, refusedLocation.Path)
	})
}

// By default a registered public client does not open its redirect
// origins to CORS, neither when it registers nor when it is updated, and it
// requires the consent of the user.
func TestRegisteredBrowserClientFailsCorsByDefault(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	cors := godi.GetRequired[services.CorsPolicyService](host.Root)

	registered := register(t, host, `{"token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb"]}`, "")
	require.Equal(t, http.StatusCreated, registered.status, registered.raw)
	require.False(t, cors.IsOriginAllowed("https://spa.example"))

	clientId := registered.text("client_id")
	token := registered.text("registration_access_token")
	updated := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token,
		`{"client_id":"`+clientId+`","token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb","https://app.example/cb"]}`))
	require.Equal(t, http.StatusOK, updated.status, updated.raw)
	require.False(t, cors.IsOriginAllowed("https://spa.example"))
	require.False(t, cors.IsOriginAllowed("https://app.example"))

	stored, err := host.Store.FindClientById(context.Background(), clientId)
	require.NoError(t, err)
	require.True(t, stored.RequireConsent)
	require.Empty(t, stored.AllowedCorsOrigins)
}

func TestRegisteredBrowserClientPassesCors(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		Registration: clientregistration.Options{PublicClientCors: true},
	})
	cors := godi.GetRequired[services.CorsPolicyService](host.Root)
	require.False(t, cors.IsOriginAllowed("https://spa.example"))

	registered := register(t, host, `{"token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb"]}`, "")
	require.Equal(t, http.StatusCreated, registered.status, registered.raw)
	require.NotContains(t, registered.body, "client_secret")
	require.Equal(t, "none", registered.text("token_endpoint_auth_method"))

	require.True(t, cors.IsOriginAllowed("https://spa.example"))
	require.False(t, cors.IsOriginAllowed("https://other.example"))

	// A secret client does not open its redirect origins to CORS.
	confidential := register(t, host, `{"redirect_uris":["https://backend.example/cb"]}`, "")
	require.Equal(t, http.StatusCreated, confidential.status, confidential.raw)
	require.False(t, cors.IsOriginAllowed("https://backend.example"))

	// Without a client the endpoint answers registration requests only; the
	// client configuration endpoint reads, updates and deletes, with the
	// registration access token.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		request, err := http.NewRequest(method, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsClientRegistration, nil)
		require.NoError(t, err)
		r := send(t, host, request)
		require.Equal(t, http.StatusMethodNotAllowed, r.status, method)
		require.Equal(t, http.MethodPost, r.header.Get("Allow"), method)
	}
	request, err := http.NewRequest(http.MethodGet, registered.text("registration_client_uri"), nil)
	require.NoError(t, err)
	r := send(t, host, request)
	require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
	require.Equal(t, "Bearer", r.header.Get("WWW-Authenticate"))
	request, err = http.NewRequest(http.MethodDelete, registered.text("registration_client_uri"), nil)
	require.NoError(t, err)
	r = send(t, host, request)
	require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
	require.Equal(t, "Bearer", r.header.Get("WWW-Authenticate"))
	request, err = http.NewRequest(http.MethodPatch, registered.text("registration_client_uri"), nil)
	require.NoError(t, err)
	r = send(t, host, request)
	require.Equal(t, http.StatusMethodNotAllowed, r.status, r.raw)
	require.Equal(t, "GET, PUT, DELETE", r.header.Get("Allow"))
}
