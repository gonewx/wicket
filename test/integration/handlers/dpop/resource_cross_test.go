// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"encoding/base64"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	wicket_dpop "github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/replay"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

// These tests carry access tokens the scene's authorization server really
// issued to a protected resource validating them with auth/jwt and DPoP
// validation, keyed by the JWKS the authorization server publishes.

const (
	resourcePath = "/api/orders"
	// resourceName names the protected resource in its nonce surface.
	resourceName = "https://api.example/"

	resourceInvalidToken = `DPoP error="invalid_token", algs="ES256"`
	resourceUseNonce     = `DPoP error="use_dpop_nonce", error_description="DPoP proof must carry the server nonce", algs="ES256"`
)

// staticResourceOptions hands the resource handler a fixed options instance.
type staticResourceOptions struct{ opts *jwt.Options }

func (m staticResourceOptions) CurrentValue() (*jwt.Options, error) { return m.opts, nil }
func (m staticResourceOptions) Get(string) (*jwt.Options, error)    { return m.opts, nil }

// resourceOptions selects the optional parts of a resource server.
type resourceOptions struct {
	// nonceKeys, when set, makes the resource demand server nonces issued
	// with these keys.
	nonceKeys wicket_dpop.NonceKeySource
	// certificates, when set, checks certificate bound tokens against the
	// certificate the request presents.
	certificates jwt.CertificateSource
}

// resourceServer is one protected resource trusting the scene's server.
type resourceServer struct {
	s      *scene
	server *httptest.Server
}

// newResourceServer starts a protected resource that validates the tokens
// of s with the JWKS fetched from the jwks_uri s publishes.
func newResourceServer(s *scene, o resourceOptions) *resourceServer {
	t := s.t
	t.Helper()
	document := s.discovery()
	issuer, _ := document["issuer"].(string)
	require.NotEmpty(t, issuer)
	jwksUri, _ := document["jwks_uri"].(string)
	require.NotEmpty(t, jwksUri)
	request, err := http.NewRequest(http.MethodGet, jwksUri, nil)
	require.NoError(t, err)
	jwks := s.do(request)
	require.Equalf(t, http.StatusOK, jwks.status, "jwks: %s", jwks.body)
	keys, err := jwk.Parse([]byte(jwks.body))
	require.NoError(t, err)
	require.Positive(t, keys.Len())

	config := jwt.DPoPValidationConfig{
		Options:  wicket_dpop.Options{SigningAlgorithms: []string{"ES256"}},
		Registry: replay.NewMemoryRegistry(),
	}
	if o.nonceKeys != nil {
		config.Options.RequireNonce = true
		config.NonceKeys = o.nonceKeys
		config.Resource = resourceName
	}
	validation, err := jwt.NewDPoPValidation(config)
	require.NoError(t, err)

	opts := jwt.NewOptions()
	opts.TokenValidationParameters = &jwt.TokenValidationParameters{
		ValidIssuer:         issuer,
		ValidAudience:       apiName,
		Keys:                keys,
		RequireSignedTokens: true,
		ValidateLifetime:    true,
	}
	opts.DPoP = validation
	opts.CertificateBindingSource = o.certificates
	monitor := staticResourceOptions{opts: opts}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	scheme := auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := jwt.NewHandler(monitor, logger, svcimpl.SystemClock{})
		if err := handler.Initialize(r, w, scheme); err != nil {
			t.Errorf("Initialize: %v", err)
			return
		}
		result, err := handler.Authenticate()
		if err == nil && result != nil && result.Succeeded() && result.Principal.FindFirst(claims.NameIdentifier) != nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		if err := handler.Challenge(nil); err != nil {
			t.Errorf("Challenge: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return &resourceServer{s: s, server: server}
}

func (rs *resourceServer) url() string { return rs.server.URL + resourcePath }

// proof signs a GET proof of key for the resource presenting token; spec
// overrides fields as for scene.proof.
func (rs *resourceServer) proof(key proofKey, token string, spec proofSpec) string {
	rs.s.t.Helper()
	spec.htm = http.MethodGet
	spec.htu = rs.url()
	extra := map[string]any{"ath": tokenHash(token)}
	maps.Copy(extra, spec.extra)
	spec.extra = extra
	return rs.s.proof(key, spec)
}

// get presents token with the DPoP scheme and proof, and the scene's client
// certificate when withCertificate is set.
func (rs *resourceServer) get(token string, proof string, withCertificate bool) reply {
	rs.s.t.Helper()
	request, err := http.NewRequest(http.MethodGet, rs.url(), nil)
	require.NoError(rs.s.t, err)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set(wicket.DPoPHeaderName, proof)
	if withCertificate {
		require.NotNil(rs.s.t, rs.s.certificate)
		request.Header.Set(certificateHeader, base64.StdEncoding.EncodeToString(rs.s.certificate.Raw))
	}
	return rs.s.do(request)
}

// call presents token with a fresh proof of key and no certificate.
func (rs *resourceServer) call(key proofKey, token string) reply {
	rs.s.t.Helper()
	return rs.get(token, rs.proof(key, token, proofSpec{}), false)
}

func requireResourceOk(t *testing.T, name string, r reply) {
	t.Helper()
	require.Equalf(t, http.StatusOK, r.status, "%s: body %s header %v", name, r.body, r.header)
}

func requireResourceChallenge(t *testing.T, name string, r reply, challenge string) {
	t.Helper()
	require.Equalf(t, http.StatusUnauthorized, r.status, "%s: body %s header %v", name, r.body, r.header)
	require.Equalf(t, []string{challenge}, r.header.Values("WWW-Authenticate"), "%s", name)
}

// requireRealToken asserts the access token is the authorization server's
// JWT bound to key.
func requireRealToken(t *testing.T, name string, s *scene, r reply, key proofKey) string {
	t.Helper()
	cnf := s.requireIssued(name, r, false)
	require.Equalf(t, key.thumbprint(), cnf["jkt"], "%s: cnf %v", name, cnf)
	return r.field("access_token")
}

func TestResourceAcceptsTokensOfThePasswordAndRefreshGrants(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	rs := newResourceServer(s, resourceOptions{})
	key := newProofKey(t)

	issued := s.token(passwordRequest(secretClientId), s.proof(key, proofSpec{}))
	token := requireRealToken(t, "password", s, issued, key)
	requireResourceOk(t, "password", rs.call(key, token))

	refreshToken := issued.field("refresh_token")
	require.NotEmpty(t, refreshToken)
	sameKey := requireRealToken(t, "refresh", s, s.token(refreshRequest(secretClientId, refreshToken), s.proof(key, proofSpec{})), key)
	requireResourceOk(t, "refresh", rs.call(key, sameKey))

	// Within one second a refresh with the same key may yield the very token
	// the password grant issued. The refresh tokens of secretClientId are not
	// bound, so refreshing with another key yields a distinct access token
	// bound to that key: the resource accepts it with that key's proof only.
	other := newProofKey(t)
	refreshed := s.token(refreshRequest(secretClientId, refreshToken), s.proof(other, proofSpec{}))
	refreshedToken := requireRealToken(t, "refresh with another key", s, refreshed, other)
	require.NotEqual(t, token, refreshedToken)
	requireResourceOk(t, "refresh with another key", rs.call(other, refreshedToken))
	requireResourceChallenge(t, "refreshed token with the first key", rs.call(key, refreshedToken), resourceInvalidToken)
}

func TestResourceAcceptsTokensOfAPushedDPoPKeyThumbprint(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true})
	rs := newResourceServer(s, resourceOptions{})
	key := newProofKey(t)

	code := s.pushedCode(key.thumbprint(), nil)
	token := requireRealToken(t, "pushed code", s, s.token(codeRequest(secretClientId, code), s.proof(key, proofSpec{})), key)
	requireResourceOk(t, "pushed code", rs.call(key, token))
}

func TestResourceChecksBothBindingsOfARealToken(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, mutualTls: true})
	rs := newResourceServer(s, resourceOptions{certificates: headerSource{}})
	key := newProofKey(t)
	other := newProofKey(t)

	issued := s.token(passwordRequest(certificateClientId), s.proof(key, proofSpec{}))
	cnf := s.requireIssued("double bound", issued, false)
	require.Equal(t, map[string]any{"jkt": key.thumbprint(), "x5t#S256": certificateThumbprint(s)}, cnf)
	token := issued.field("access_token")

	requireResourceChallenge(t, "without certificate", rs.get(token, rs.proof(key, token, proofSpec{}), false), resourceInvalidToken)
	requireResourceChallenge(t, "proof of another key", rs.get(token, rs.proof(other, token, proofSpec{}), true), resourceInvalidToken)
	requireResourceOk(t, "both bindings", rs.get(token, rs.proof(key, token, proofSpec{}), true))
}

func TestServerNoncesDoNotCrossBetweenTheServerAndTheResource(t *testing.T) {
	// The authorization server and the resource share one nonce key source;
	// the nonce surfaces alone keep their nonces apart.
	keys := nonceKeys(t, nonceKey("k1", 1))
	s := newScene(t, sceneOptions{enable: true, nonceKeys: keys})
	rs := newResourceServer(s, resourceOptions{nonceKeys: keys})
	key := newProofKey(t)

	serverNonce := requireUseNonce(t, "token without nonce", s.token(passwordRequest(secretClientId), s.proof(key, proofSpec{})))
	issued := s.token(passwordRequest(secretClientId), s.proof(key, withNonce(serverNonce)))
	token := requireRealToken(t, "token with nonce", s, issued, key)

	// The resource refuses the server's nonce.
	{
		r := rs.get(token, rs.proof(key, token, withNonce(serverNonce)), false)
		requireResourceChallenge(t, "server nonce at the resource", r, resourceUseNonce)
		resourceNonce := r.header.Get(wicket.DPoPNonceHeaderName)
		require.NotEmpty(t, resourceNonce)
		require.NotEqual(t, serverNonce, resourceNonce)
		requireResourceOk(t, "resource nonce at the resource", rs.get(token, rs.proof(key, token, withNonce(resourceNonce)), false))
	}

	// The server refuses the resource's nonce.
	{
		challenged := rs.get(token, rs.proof(key, token, proofSpec{}), false)
		requireResourceChallenge(t, "resource without nonce", challenged, resourceUseNonce)
		resourceNonce := challenged.header.Get(wicket.DPoPNonceHeaderName)
		require.NotEmpty(t, resourceNonce)

		fresh := requireUseNonce(t, "resource nonce at the server",
			s.token(passwordRequest(secretClientId), s.proof(key, withNonce(resourceNonce))))
		require.NotEqual(t, resourceNonce, fresh)
		requireRealToken(t, "server nonce at the server", s,
			s.token(passwordRequest(secretClientId), s.proof(key, withNonce(fresh))), key)
	}
}
