// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hardening

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
)

const (
	es256CibaClientId       = "ciba-es256-client"
	unregisteredCibaClients = "ciba-unregistered-client"
)

// TestCibaRequestSigningAlgorithmEnforced posts signed CIBA requests to
// /connect/ciba while asymmetric request objects are required: a client that
// registered ES256 is answered invalid_request for a valid PS256 object and
// served for an ES256 one, and a client that registered no algorithm is
// refused its signed requests. A refused request is not stored.
func TestCibaRequestSigningAlgorithmEnforced(t *testing.T) {
	keys := newKeys(t)
	pipeline := integration_common.NewWicketPipeline()
	pipeline.BackchannelAuthenticationUserValidator = loginHintUsers{}
	registry := &countingRegistry{Registry: replay.NewMemoryRegistry()}

	client := func(clientId, algorithm string) *storage_models.Client {
		secret := storage_models.NewSecret()
		secret.Value = utils.Sha256(sharedSecret)
		client := storage_models.NewClient()
		client.ClientId = clientId
		client.ClientSecrets = []*storage_models.Secret{
			secret,
			jwkSecret(t, publicJwk(t, keys.ec, "ec")),
			jwkSecret(t, publicJwk(t, keys.rsa, "rsa")),
		}
		_ = client.SetAllowedGrantTypes(wicket.GrantTypesBackchannelAuthentication)
		client.AllowedScopes = []string{"openid", "profile"}
		client.BackchannelAuthenticationRequestSigningAlgorithm = algorithm
		return client
	}
	pipeline.Clients = []*storage_models.Client{client(es256CibaClientId, "ES256"), client(unregisteredCibaClients, "")}
	pipeline.IdentityScopes = append(pipeline.IdentityScopes,
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	)
	cfg := pipeline.Root.ServerConfig()
	cfg.SetReplayRegistry(registry)
	cfg.RequireAsymmetricRequestObjects()
	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)

	var issuer string
	{
		response, err := http.Get(pipeline.TestServer.URL + integration_common.DiscoveryEndpoint)
		if err != nil {
			t.Fatal(err)
		}
		document := reply{status: response.StatusCode}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		document.body = string(body)
		issuer = document.field("issuer")
		if issuer == "" {
			t.Fatalf("discovery names no issuer: %s", body)
		}
	}

	sequence := 0
	sign := func(clientId string, algorithm jwa.SignatureAlgorithm, key any, kid string) string {
		t.Helper()
		sequence++
		now := time.Now()
		token := jwt.New()
		for name, value := range map[string]any{
			"iss":        clientId,
			"aud":        issuer,
			"exp":        now.Add(time.Minute).Unix(),
			"iat":        now.Unix(),
			"nbf":        now.Add(-time.Second).Unix(),
			"jti":        fmt.Sprintf("signing-%d", sequence),
			"scope":      "openid profile",
			"login_hint": "object-user",
		} {
			if err := token.Set(name, value); err != nil {
				t.Fatal(err)
			}
		}
		headers := jws.NewHeaders()
		_ = headers.Set(jws.KeyIDKey, kid)
		signed, err := jwt.Sign(token, jwt.WithKey(algorithm, key, jws.WithProtectedHeaders(headers)))
		if err != nil {
			t.Fatal(err)
		}
		return string(signed)
	}
	post := func(clientId, requestObject string) reply {
		t.Helper()
		form := url.Values{
			"client_id":     {clientId},
			"client_secret": {sharedSecret},
			"request":       {requestObject},
		}
		response, err := http.PostForm(pipeline.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, form)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return reply{status: response.StatusCode, body: string(body), header: response.Header}
	}
	requests := godi.GetRequired[storage.BackchannelAuthenticationRequestStore](pipeline.Root)
	drain := func() int {
		t.Helper()
		removed, err := requests.RemoveExpired(context.Background(), time.Now().Add(24*365*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return removed
	}
	refused := func(name string, r reply) {
		t.Helper()
		if r.status != http.StatusBadRequest || r.field("error") != "invalid_request" || r.field("auth_req_id") != "" || r.field("error_description") != "" {
			t.Fatalf("%s: status %d body %s; want 400 invalid_request without a description", name, r.status, r.body)
		}
		if stored := drain(); stored != 0 {
			t.Fatalf("%s: %d requests stored", name, stored)
		}
	}

	before := registry.registers.Load()
	refused("ES256 client, PS256 object", post(es256CibaClientId, sign(es256CibaClientId, jwa.PS256(), keys.rsa, "rsa")))
	refused("ES256 client, RS256 object", post(es256CibaClientId, sign(es256CibaClientId, jwa.RS256(), keys.rsa, "rsa")))
	refused("unregistered client, ES256 object", post(unregisteredCibaClients, sign(unregisteredCibaClients, jwa.ES256(), keys.ec, "ec")))
	refused("unregistered client, PS256 object", post(unregisteredCibaClients, sign(unregisteredCibaClients, jwa.PS256(), keys.rsa, "rsa")))
	if registers := registry.registers.Load() - before; registers != 0 {
		t.Fatalf("%d jti registrations for refused objects, want 0", registers)
	}

	accepted := post(es256CibaClientId, sign(es256CibaClientId, jwa.ES256(), keys.ec, "ec"))
	if accepted.status != http.StatusOK || accepted.field("auth_req_id") == "" {
		t.Fatalf("ES256 client, ES256 object: status %d body %s; want an auth_req_id", accepted.status, accepted.body)
	}
	if stored := drain(); stored != 1 {
		t.Fatalf("ES256 client, ES256 object: %d requests stored, want 1", stored)
	}
}

// TestCibaRequestSigningAlgorithmWithoutSignedRequests serves a client that
// registered a request signing algorithm while asymmetric request objects
// are not required: its configuration is invalid, so the CIBA endpoint does
// not find it, while a client without the algorithm is served as before.
func TestCibaRequestSigningAlgorithmWithoutSignedRequests(t *testing.T) {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.BackchannelAuthenticationUserValidator = loginHintUsers{}
	client := func(clientId, algorithm string) *storage_models.Client {
		secret := storage_models.NewSecret()
		secret.Value = utils.Sha256(sharedSecret)
		client := storage_models.NewClient()
		client.ClientId = clientId
		client.ClientSecrets = []*storage_models.Secret{secret}
		_ = client.SetAllowedGrantTypes(wicket.GrantTypesBackchannelAuthentication)
		client.AllowedScopes = []string{"openid", "profile"}
		client.BackchannelAuthenticationRequestSigningAlgorithm = algorithm
		return client
	}
	pipeline.Clients = []*storage_models.Client{client(es256CibaClientId, "ES256"), client(unregisteredCibaClients, "")}
	pipeline.IdentityScopes = append(pipeline.IdentityScopes,
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	)
	pipeline.Initialize()
	t.Cleanup(pipeline.TestServer.Close)

	post := func(clientId string) reply {
		t.Helper()
		form := url.Values{
			"client_id":     {clientId},
			"client_secret": {sharedSecret},
			"scope":         {"openid profile"},
			"login_hint":    {"form-user"},
		}
		response, err := http.PostForm(pipeline.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, form)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return reply{status: response.StatusCode, body: string(body), header: response.Header}
	}
	if r := post(unregisteredCibaClients); r.status != http.StatusOK || r.field("auth_req_id") == "" {
		t.Fatalf("client without the algorithm: status %d body %s; want an auth_req_id", r.status, r.body)
	}
	if r := post(es256CibaClientId); r.status == http.StatusOK || r.field("error") != "invalid_client" {
		t.Fatalf("client with the algorithm: status %d body %s; want invalid_client", r.status, r.body)
	}
}
