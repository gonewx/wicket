// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientregistration"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/netguard"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// acceptCounter counts the TCP connections a listener accepts, which tells
// a connection refused before it was made from one whose TLS handshake
// failed afterwards.
type acceptCounter struct {
	net.Listener
	accepted atomic.Int64
}

func (l *acceptCounter) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// countedTarget is a TLS server on the loopback interface, addressed by the
// name localhost, whose certificate the server under test does not trust.
type countedTarget struct {
	listener *acceptCounter
	port     string
}

func newCountedTarget(t *testing.T) *countedTarget {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	listener := &acceptCounter{Listener: server.Listener}
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return &countedTarget{listener: listener, port: port}
}

func (c *countedTarget) url(path string) string { return "https://localhost:" + c.port + path }

func (c *countedTarget) requireNotReached(t *testing.T) {
	t.Helper()
	// A refused dial is refused before the connection is made and the call
	// has returned, so the listener has nothing left to accept.
	require.Zero(t, c.listener.accepted.Load(), "the target accepted a connection")
}

func (c *countedTarget) requireReached(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return c.listener.accepted.Load() >= 1 }, 5*time.Second, 10*time.Millisecond,
		"the target accepted no connection")
}

func refusingHost(t *testing.T, declare func(*di.ServerConfig)) *integration_common.ClientRegistrationHost {
	t.Helper()
	return integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		Registration: clientregistration.Options{RefusePrivateNetworkUris: true},
		Declare:      declare,
	})
}

func TestRegistrationEndpointRefusesPrivateNetworkUris(t *testing.T) {
	t.Parallel()
	host := refusingHost(t, nil)

	for _, member := range []string{"jwks_uri", "backchannel_logout_uri", "client_uri", "logo_uri"} {
		for _, value := range []string{"http://app.example/x", "https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/", "https://0x7f.1/"} {
			metadata := fmt.Sprintf(`{"redirect_uris":["https://app.example/cb"],%q:%q}`, member, value)
			r := register(t, host, metadata, "")
			require.Equal(t, http.StatusBadRequest, r.status, r.raw)
			require.Equal(t, "invalid_client_metadata", r.field("error"), r.raw)
			require.Contains(t, r.text("error_description"), member, r.raw)
			require.Empty(t, r.text("client_id"))
		}
	}

	clientId, _, token := registerSecretClient(t, host, `{"redirect_uris":["https://app.example/cb"],"backchannel_logout_uri":"https://app.example/bcl"}`)
	body := `{"client_id":"` + clientId + `","redirect_uris":["https://app.example/cb"],"backchannel_logout_uri":"https://10.0.0.1/"}`
	r := send(t, host, managementRequest(t, host, http.MethodPut, clientId, token, body))
	require.Equal(t, http.StatusBadRequest, r.status, r.raw)
	require.Equal(t, "invalid_client_metadata", r.field("error"), r.raw)
	require.Contains(t, r.text("error_description"), "backchannel_logout_uri")
	client, err := host.ClientStore(t).FindClientById(t.Context(), clientId)
	require.NoError(t, err)
	require.Equal(t, "https://app.example/bcl", client.BackChannelLogoutUri)
}

func TestRegistrationEndpointKeepsPrivateNetworkUrisWhileTheSwitchIsOff(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	r := register(t, host, `{"redirect_uris":["https://app.example/cb"],"jwks_uri":"http://10.0.0.1/j","backchannel_logout_uri":"https://127.0.0.1/bcl"}`, "")
	require.Equal(t, http.StatusCreated, r.status, r.raw)
}

func enablePrivateKeyJwt(cfg *di.ServerConfig) {
	cfg.SetReplayRegistry(replay.NewMemoryRegistry())
	cfg.EnablePrivateKeyJwt(clientassertion.Options{})
}

// clientAssertion signs a private_key_jwt assertion for clientId with a
// fresh ES256 key; the key set is never reached, so the key is not
// registered anywhere.
func clientAssertion(t *testing.T, clientId, audience string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "client-authentication+jwt"})
	require.NoError(t, err)
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": clientId, "sub": clientId, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": fmt.Sprintf("jti-%d", now.UnixNano()),
	})
	require.NoError(t, err)
	input := encode(header) + "." + encode(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	return input + "." + encode(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func issuerOf(t *testing.T, host *integration_common.ClientRegistrationHost) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, host.TestServer.URL+"/.well-known/openid-configuration", nil)
	require.NoError(t, err)
	r := send(t, host, request)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	issuer := r.text("issuer")
	require.NotEmpty(t, issuer)
	return issuer
}

// jwksFetchThroughTheTokenEndpoint registers a private_key_jwt client whose
// jwks_uri names the target by localhost and authenticates it at the token
// endpoint, which makes the server fetch the key set.
func jwksFetchThroughTheTokenEndpoint(t *testing.T, host *integration_common.ClientRegistrationHost, target *countedTarget) reply {
	t.Helper()
	registered := register(t, host, `{"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"`+target.url("/jwks")+`",
		"grant_types":["client_credentials"],"scope":"api"}`, "")
	require.Equal(t, http.StatusCreated, registered.status, registered.raw)
	clientId := registered.text("client_id")

	form := url.Values{
		"grant_type":            {wicket.GrantTypeClientCredentials},
		"scope":                 {integration_common.ClientRegistrationHostApiScope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {clientAssertion(t, clientId, issuerOf(t, host))},
	}
	request, err := http.NewRequest(http.MethodPost, host.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return send(t, host, request)
}

func TestJwksFetchRefusesANameResolvingToAPrivateAddress(t *testing.T) {
	t.Parallel()
	target := newCountedTarget(t)
	host := refusingHost(t, enablePrivateKeyJwt)

	r := jwksFetchThroughTheTokenEndpoint(t, host, target)
	// An assertion is posted in the body, not the Authorization header, so
	// the failed authentication is answered with 400 (RFC 6749 section 5.2).
	require.Equal(t, http.StatusBadRequest, r.status, r.raw)
	require.Equal(t, "invalid_client", r.field("error"), r.raw)
	target.requireNotReached(t)
}

func TestJwksFetchReachesAPrivateAddressWhileTheSwitchIsOff(t *testing.T) {
	t.Parallel()
	target := newCountedTarget(t)
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{Declare: enablePrivateKeyJwt})

	r := jwksFetchThroughTheTokenEndpoint(t, host, target)
	// The handshake fails on the untrusted certificate after the connection
	// was made.
	require.Equal(t, http.StatusBadRequest, r.status, r.raw)
	require.Equal(t, "invalid_client", r.field("error"), r.raw)
	target.requireReached(t)
}

func backChannelLogoutClient(t *testing.T, host *integration_common.ClientRegistrationHost) services.BackChannelLogoutHttpClient {
	t.Helper()
	scope := host.Root.CreateScope()
	t.Cleanup(func() { _ = scope.Close() })
	return godi.GetRequired[services.BackChannelLogoutHttpClient](scope)
}

func TestBackChannelLogoutRefusesANameResolvingToAPrivateAddress(t *testing.T) {
	t.Parallel()
	target := newCountedTarget(t)
	host := refusingHost(t, nil)

	err := backChannelLogoutClient(t, host).Post(target.url("/bcl"), url.Values{"logout_token": {"token"}})
	require.Error(t, err)
	require.True(t, errors.Is(err, netguard.ErrRefusedAddress), "error = %v", err)
	target.requireNotReached(t)
}

func TestBackChannelLogoutReachesAPrivateAddressWhileTheSwitchIsOff(t *testing.T) {
	t.Parallel()
	target := newCountedTarget(t)
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})

	err := backChannelLogoutClient(t, host).Post(target.url("/bcl"), url.Values{"logout_token": {"token"}})
	require.Error(t, err)
	target.requireReached(t)
}

func TestHostInjectedBackChannelLogoutClientIsKept(t *testing.T) {
	t.Parallel()
	injected := &http.Client{Timeout: time.Second}
	host := refusingHost(t, func(cfg *di.ServerConfig) { cfg.SetBackChannelLogoutHttpClient(injected) })
	require.Same(t, injected, host.Root.ServerConfig().BackChannelLogoutHttpClient())
}
