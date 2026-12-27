// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/replay"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const assertedIssuer = "https://issuer.example"

// assertingFixture is a hint fixture whose client1 signs its assertions and
// its request objects with key.
func assertingFixture(t *testing.T, asymmetric bool) (*hintFixture, func(claims map[string]any) string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := newHintFixture(t, hintSetup{users: &scriptedUsers{subject: hintUser}, configure: func(p *integration_common.WicketPipeline) {
		public, err := jwk.Import(key.Public())
		require.NoError(t, err)
		require.NoError(t, public.Set(jwk.KeyIDKey, "k1"))
		raw, err := json.Marshal(public)
		require.NoError(t, err)
		client := p.Clients[0]
		client.TokenEndpointAuthMethod = wicket.EndpointAuthenticationMethodsPrivateKeyJwt
		client.Jwks = `{"keys":[` + string(raw) + `]}`
		secret := storage_models.NewSecret()
		secret.Type = wicket.SecretTypesJsonWebKey
		secret.Value = string(raw)
		client.ClientSecrets = []*storage_models.Secret{secret}
		godi.GetRequired[*config_options.WicketOptions](p.Root).IssuerUri = assertedIssuer
		cfg := p.Root.ServerConfig()
		cfg.SetReplayRegistry(replay.NewMemoryRegistry())
		cfg.EnablePrivateKeyJwt(clientassertion.Options{})
		if asymmetric {
			client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
			cfg.RequireAsymmetricRequestObjects()
		}
	}})
	return f, func(claims map[string]any) string {
		now := time.Now().Unix()
		payload := map[string]any{"iss": "client1", "sub": "client1", "aud": assertedIssuer, "iat": now, "nbf": now, "exp": now + 60}
		for name, value := range claims {
			payload[name] = value
		}
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, "k1"))
		signed, err := jws.Sign(raw, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		return string(signed)
	}
}

func (f *hintFixture) postAsserted(assertion string, form url.Values) hintAnswer {
	f.t.Helper()
	values := url.Values{
		"client_id": {"client1"}, "client_assertion": {assertion},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}
	for name, list := range form {
		values[name] = list
	}
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, values)
	require.NoError(f.t, err)
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	require.NoError(f.t, err)
	return hintAnswer{status: response.StatusCode, body: string(body), header: response.Header}
}

func (a hintAnswer) mustRefuse(t *testing.T, description string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, a.status, a.body)
	require.Equal(t, "invalid_request", a.get("error"), a.body)
	require.Equal(t, description, a.get("error_description"), a.body)
}

func TestRepeatedParameterDoesNotSpendTheAssertion(t *testing.T) {
	t.Parallel()
	f, sign := assertingFixture(t, false)
	assertion := sign(map[string]any{"jti": "assertion"})
	f.postAsserted(assertion, url.Values{"scope": {"openid", "openid"}, "login_hint": {"bob"}}).mustRefuse(t, "scope must not be repeated")
	corrected := url.Values{"scope": {"openid"}, "login_hint": {"bob"}}
	accepted := f.postAsserted(assertion, corrected)
	require.Equal(t, http.StatusOK, accepted.status, accepted.body)
	again := f.postAsserted(assertion, corrected)
	require.Equal(t, "invalid_client", again.get("error"), again.body)
}

func TestRepeatedOuterParametersNextToASignedRequest(t *testing.T) {
	t.Parallel()
	f, sign := assertingFixture(t, true)
	object := func(id string) string {
		return sign(map[string]any{"jti": id, "scope": "openid", "login_hint": "bob"})
	}
	accepted := f.postAsserted(sign(map[string]any{"jti": "assertion-1"}), url.Values{
		"request": {object("object-1")}, "scope": {"scope1", "openid"}, "login_hint": {"a", "b"}})
	require.Equal(t, http.StatusOK, accepted.status, accepted.body)
	f.postAsserted(sign(map[string]any{"jti": "assertion-2"}), url.Values{
		"request": {object("object-2")}, "client_id": {"client1", "client1"}}).mustRefuse(t, "client_id must not be repeated")
}

// TestRepeatedOuterParametersThatAreUsed covers the default assembly, which
// does not read the request object and uses the parameters next to it.
func TestRepeatedOuterParametersThatAreUsed(t *testing.T) {
	t.Parallel()
	f, sign := assertingFixture(t, false)
	object := sign(map[string]any{"jti": "object", "scope": "openid", "login_hint": "bob"})
	f.postAsserted(sign(map[string]any{"jti": "assertion-1"}), url.Values{
		"request": {object}, "scope": {"openid", "scope1"}, "login_hint": {"bob"}}).mustRefuse(t, "scope must not be repeated")
	accepted := f.postAsserted(sign(map[string]any{"jti": "assertion-2"}), url.Values{
		"request": {object}, "scope": {"openid"}, "login_hint": {"bob"}})
	require.Equal(t, http.StatusOK, accepted.status, accepted.body)
}
