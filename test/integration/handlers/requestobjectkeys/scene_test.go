// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package requestobjectkeys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	issuer      = "https://issuer.example"
	clientId    = "client"
	redirectUri = "https://client/callback"
	fetchFailed = "JWK Set of the client could not be fetched"
)

// signingKeys are the keys of the tests, made once.
var signingKeys = sync.OnceValue(func() (keys struct {
	rsa       [2]*rsa.PrivateKey
	ec        [11]*ecdsa.PrivateKey
	ed        ed25519.PrivateKey
	symmetric []byte
}) {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	var err error
	for i := range keys.rsa {
		keys.rsa[i], err = rsa.GenerateKey(rand.Reader, 2048)
		must(err)
	}
	for i := range keys.ec {
		keys.ec[i], err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
	}
	_, keys.ed, err = ed25519.GenerateKey(rand.Reader)
	must(err)
	keys.symmetric = bytes.Repeat([]byte{7}, 32)
	return keys
})

// publicJwk is the JWK of the public part of key, with members set on it.
func publicJwk(t *testing.T, key any, members map[string]any) string {
	t.Helper()
	imported, err := jwk.Import(key)
	require.NoError(t, err)
	public, err := imported.PublicKey()
	require.NoError(t, err)
	for name, value := range members {
		require.NoError(t, public.Set(name, value))
	}
	raw, err := json.Marshal(public)
	require.NoError(t, err)
	return string(raw)
}

func withKid(kid string) map[string]any { return map[string]any{"kid": kid} }

func keySet(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

func jwkSecret(value string) *storage_models.Secret {
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesJsonWebKey
	secret.Value = value
	return secret
}

// certificateSecret holds a certificate of key that is no longer valid: only
// its public key matters.
func certificateSecret(t *testing.T, key *rsa.PrivateKey) *storage_models.Secret {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	document, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesX509CertificateBase64
	secret.Value = base64.StdEncoding.EncodeToString(document)
	return secret
}

// registration is what a client registers and a request object it sends.
type registration struct {
	name    string
	secrets []*storage_models.Secret
	jwks    string
	// published is the document at the JwksUri; the client registers one when
	// it is set. status is what the address answers, 200 when zero.
	published string
	status    int
	// withoutAssertions leaves private_key_jwt off.
	withoutAssertions bool
	// configure, when set, changes the server before it starts.
	configure func(*integration_common.WicketPipeline)

	algorithm jwa.SignatureAlgorithm
	key       any
	kid       string

	accepted bool
	// fetches is the number of requests the JwksUri receives.
	fetches int64
}

type scene struct {
	t        *testing.T
	pipeline *integration_common.WicketPipeline
	r        registration
	requests atomic.Int64
	logs     bytes.Buffer
	sequence int
}

type loginHintUsers struct{}

func (loginHintUsers) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	validation.Subject = claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("bob"))}))))
	return nil
}

func newScene(t *testing.T, r registration, asymmetric bool) *scene {
	t.Helper()
	s := &scene{t: t, pipeline: integration_common.NewWicketPipeline(), r: r}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		if r.status != 0 {
			w.WriteHeader(r.status)
		}
		_, _ = io.WriteString(w, r.published)
	}))
	t.Cleanup(server.Close)

	shared := storage_models.NewSecret()
	shared.Value = utils.Sha256("secret")
	client := storage_models.NewClient()
	client.ClientId = clientId
	client.RequireRequestObject = true
	client.ClientSecrets = append([]*storage_models.Secret{shared}, r.secrets...)
	client.Jwks = r.jwks
	if r.published != "" {
		client.JwksUri = server.URL + "/jwks"
	}
	require.NoError(t, client.SetAllowedGrantTypes([]string{wicket.GrantTypeImplicit, wicket.GrantTypeBackchannelAuthentication}))
	client.RedirectUris = []string{redirectUri}
	client.AllowedScopes = []string{"openid"}
	s.pipeline.Clients = []*storage_models.Client{client}
	s.pipeline.IdentityScopes = append(s.pipeline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	s.pipeline.BackchannelAuthenticationUserValidator = loginHintUsers{}

	godi.GetRequired[*config_options.WicketOptions](s.pipeline.Root).IssuerUri = issuer
	cfg := s.pipeline.Root.ServerConfig()
	cfg.SetLogger(slog.New(slog.NewTextHandler(&s.logs, nil)))
	cfg.SetReplayRegistry(replay.NewMemoryRegistry())
	s.pipeline.EnablePushedAuthorization(pushedauth.Options{})
	if !r.withoutAssertions {
		cfg.EnablePrivateKeyJwt(clientassertion.Options{HTTPClient: server.Client()})
	}
	if asymmetric {
		cfg.RequireAsymmetricRequestObjects()
		client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
		if slices.Contains(clientassertion.SupportedSigningAlgorithms(), r.algorithm.String()) {
			client.BackchannelAuthenticationRequestSigningAlgorithm = r.algorithm.String()
		}
	}
	if r.configure != nil {
		r.configure(s.pipeline)
	}
	s.pipeline.Initialize()
	t.Cleanup(s.pipeline.TestServer.Close)
	return s
}

func (s *scene) object(claims map[string]any) string {
	s.t.Helper()
	s.sequence++
	now := time.Now()
	payload := map[string]any{"iss": clientId, "aud": issuer, "jti": fmt.Sprintf("object-%d", s.sequence),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scope": "openid"}
	for name, value := range claims {
		payload[name] = value
	}
	raw, err := json.Marshal(payload)
	require.NoError(s.t, err)
	headers := jws.NewHeaders()
	if s.r.kid != "" {
		require.NoError(s.t, headers.Set(jws.KeyIDKey, s.r.kid))
	}
	signed, err := jws.Sign(raw, jws.WithKey(s.r.algorithm, s.r.key, jws.WithProtectedHeaders(headers)))
	require.NoError(s.t, err)
	return string(signed)
}

func (s *scene) authorizeObject() string {
	return s.object(map[string]any{"client_id": clientId, "response_type": "id_token", "redirect_uri": redirectUri, "nonce": "nonce"})
}

func (s *scene) authorize() bool {
	s.t.Helper()
	address, err := s.pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
		ClientId: clientId, ResponseType: "id_token", Extra: url.Values{"request": {s.authorizeObject()}},
	})
	require.NoError(s.t, err)
	s.pipeline.LoginRequest, s.pipeline.ErrorMessage = nil, nil
	response, err := s.pipeline.BrowserClient.Get(address.String())
	require.NoError(s.t, err)
	require.NoError(s.t, response.Body.Close())
	if s.pipeline.ErrorMessage != nil {
		require.Equal(s.t, "invalid_request_object", s.pipeline.ErrorMessage.Error)
		require.Nil(s.t, s.pipeline.LoginRequest)
		return false
	}
	require.NotNil(s.t, s.pipeline.LoginRequest)
	return true
}

func (s *scene) post(endpoint string, object string) (int, string) {
	s.t.Helper()
	response, err := http.PostForm(s.pipeline.TestServer.URL+endpoint, url.Values{
		"client_id": {clientId}, "client_secret": {"secret"}, "request": {object}})
	require.NoError(s.t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(s.t, err)
	return response.StatusCode, string(body)
}

func (s *scene) push() bool {
	s.t.Helper()
	status, body := s.post("/"+wicket.ProtocolRoutePathsPushedAuthorization, s.authorizeObject())
	if status != http.StatusCreated {
		require.Equal(s.t, http.StatusBadRequest, status, body)
		require.Equal(s.t, "invalid_request_object", gjson.Get(body, "error").String(), body)
		return false
	}
	return true
}

func (s *scene) ciba() bool {
	s.t.Helper()
	status, body := s.post(integration_common.BackchannelAuthenticationEndpoint, s.object(map[string]any{"login_hint": "bob"}))
	if status != http.StatusOK {
		require.Equal(s.t, http.StatusBadRequest, status, body)
		require.Equal(s.t, "invalid_request", gjson.Get(body, "error").String(), body)
		return false
	}
	return true
}

// check sends the object to the three endpoints that read request objects.
// The endpoint for backchannel authentication does so while request objects
// have to be signed asymmetrically.
func check(t *testing.T, registrations []registration) {
	t.Helper()
	for _, r := range registrations {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t, r, false)
			require.Equal(t, r.accepted, s.authorize(), "authorization endpoint")
			require.Equal(t, r.accepted, s.push(), "pushed authorization request endpoint")
			s.finish()

			s = newScene(t, r, true)
			asymmetric := slices.Contains(clientassertion.SupportedSigningAlgorithms(), r.algorithm.String())
			require.Equal(t, r.accepted && asymmetric, s.authorize(), "authorization endpoint, asymmetric only")
			require.Equal(t, r.accepted && asymmetric, s.ciba(), "backchannel authentication endpoint")
			s.finish()
		})
	}
}

func (s *scene) finish() {
	s.t.Helper()
	s.pipeline.TestServer.Close()
	require.Equal(s.t, s.r.fetches, s.requests.Load(), "requests to the JwksUri")
	require.Equal(s.t, s.r.fetches > 0 && s.r.status != 0, strings.Contains(s.logs.String(), fetchFailed), "warning about the fetch")
}
