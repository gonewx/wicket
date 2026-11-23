// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// publicPrefix is the path prefix the proxy serves wicket under.
const publicPrefix = "/auth"

// proxy is a reverse proxy terminating TLS in front of a scene, the way a
// deployment exposes wicket at a public URL. It strips its prefix from the
// path and forwards to the scene's plain HTTP server with the Host of that
// server, so wicket sees neither the public scheme, host nor prefix.
type proxy struct {
	server *httptest.Server
	prefix string
	target atomic.Pointer[url.URL]
}

// newProxy starts a TLS proxy serving under prefix; the target is set once
// the scene runs, see forwardTo.
func newProxy(t *testing.T, prefix string) *proxy {
	t.Helper()
	p := &proxy{prefix: prefix}
	reverse := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Path = strings.TrimPrefix(r.Out.URL.Path, p.prefix)
		r.Out.URL.RawPath = strings.TrimPrefix(r.Out.URL.RawPath, p.prefix)
		r.SetURL(p.target.Load())
	}}
	p.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, p.prefix+"/") {
			http.NotFound(w, r)
			return
		}
		reverse.ServeHTTP(w, r)
	}))
	t.Cleanup(p.server.Close)
	return p
}

// public is the public base URL of the proxy, its prefix included.
func (p *proxy) public() string { return p.server.URL + p.prefix }

func (p *proxy) forwardTo(t *testing.T, s *scene) {
	t.Helper()
	target, err := url.Parse(s.pipeline.TestServer.URL)
	require.NoError(t, err)
	p.target.Store(target)
}

// do sends request through the proxy, trusting its certificate.
func (p *proxy) do(t *testing.T, request *http.Request) reply {
	t.Helper()
	response, err := p.server.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return reply{status: response.StatusCode, body: string(body), header: response.Header}
}

// proxiedScene is a DPoP scene reached through a TLS proxy serving under
// prefix; base is the trusted external base the scene declares, "" for
// none.
func proxiedScene(t *testing.T, prefix string, base func(p *proxy) string, o sceneOptions) (*scene, *proxy) {
	t.Helper()
	p := newProxy(t, prefix)
	o.enable = true
	if base != nil {
		o.externalBase = base(p)
	}
	s := newScene(t, o)
	p.forwardTo(t, s)
	return s, p
}

// proxiedToken posts the password grant of clientId to the token endpoint
// at the public URL with proof.
func proxiedToken(t *testing.T, p *proxy, endpoint string, clientId string, proof string) reply {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(passwordRequest(clientId).Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, proof)
	return p.do(t, request)
}

// proxiedPush pushes the authorization parameters of secretClientId to the
// pushed authorization request endpoint at the public URL with proof.
func proxiedPush(t *testing.T, p *proxy, endpoint string, proof string) reply {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(authorizationParameters(nil).Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(secretClientId), url.QueryEscape(sharedSecret))
	request.Header.Set(wicket.DPoPHeaderName, proof)
	return p.do(t, request)
}

// proxiedUserInfo presents token with the DPoP scheme and proof to the
// userinfo endpoint at the public URL.
func proxiedUserInfo(t *testing.T, p *proxy, endpoint string, token string, proof string) reply {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set(wicket.DPoPHeaderName, proof)
	return p.do(t, request)
}

// requireTokenError asserts a token endpoint error response.
func requireTokenError(t *testing.T, name string, r reply, code string) {
	t.Helper()
	require.Equalf(t, http.StatusBadRequest, r.status, "%s: %s", name, r.body)
	require.Equalf(t, code, r.field("error"), "%s: %s", name, r.body)
}

// requireExternalBaseServed runs token, pushed authorization request and
// userinfo through the proxy of a scene declaring a trusted external base
// whose endpoints are named by public: proofs naming the public URLs are
// accepted, proofs naming the URLs wicket is reached on directly are
// refused.
func requireExternalBaseServed(t *testing.T, s *scene, p *proxy, public string) {
	t.Helper()
	key := newProofKey(t)
	publicToken := public + integration_common.TokenEndpoint
	publicPush := public + "/" + wicket.ProtocolRoutePathsPushedAuthorization
	publicUserInfo := public + integration_common.UserInfoEndpoint

	issued := proxiedToken(t, p, publicToken, secretClientId, s.proof(key, proofSpec{htu: publicToken}))
	require.Equalf(t, http.StatusOK, issued.status, "token: %s", issued.body)
	require.Equal(t, wicket.TokenResponseTypesDPoP, issued.field("token_type"))
	token := issued.field("access_token")
	require.NotEmpty(t, token)

	pushed := proxiedPush(t, p, publicPush, s.pushProof(key, proofSpec{htu: publicPush}))
	require.Equalf(t, http.StatusCreated, pushed.status, "push: %s", pushed.body)
	require.NotEmpty(t, pushed.field("request_uri"))

	requireUserInfo(t, "userinfo", proxiedUserInfo(t, p, publicUserInfo, token,
		s.userInfoProof(key, token, proofSpec{htu: publicUserInfo})))

	requireTokenError(t, "token with the internal htu",
		proxiedToken(t, p, publicToken, secretClientId, s.proof(key, proofSpec{})), "invalid_dpop_proof")
	requirePushError(t, "push with the internal htu",
		proxiedPush(t, p, publicPush, s.pushProof(key, proofSpec{})), "invalid_dpop_proof", "")
	requireChallenge(t, "userinfo with the internal htu",
		proxiedUserInfo(t, p, publicUserInfo, token, s.userInfoProof(key, token, proofSpec{})),
		http.StatusUnauthorized, challengeInvalidProof)
}

func TestDPoPExternalBaseBehindAPrefixStrippingProxy(t *testing.T) {
	for name, base := range map[string]func(p *proxy) string{
		"base":                  func(p *proxy) string { return p.public() },
		"base with a slash":     func(p *proxy) string { return p.public() + "/" },
		"base with white space": func(p *proxy) string { return "  " + p.public() + "/  " },
	} {
		t.Run(name, func(t *testing.T) {
			s, p := proxiedScene(t, publicPrefix, base, sceneOptions{pushedAuthorization: true})
			requireExternalBaseServed(t, s, p, p.public())
		})
	}
}

func TestDPoPExternalBaseBehindATlsTerminatingProxy(t *testing.T) {
	s, p := proxiedScene(t, "", func(p *proxy) string { return p.public() }, sceneOptions{pushedAuthorization: true})
	require.True(t, strings.HasPrefix(p.public(), "https://"))
	requireExternalBaseServed(t, s, p, p.public())
}

func TestDPoPWithoutExternalBaseBehindAProxy(t *testing.T) {
	// Without the base the htu is derived from the request wicket receives:
	// the public URL is refused and the internal one accepted, as before.
	s, p := proxiedScene(t, publicPrefix, nil, sceneOptions{})
	key := newProofKey(t)
	publicToken := p.public() + integration_common.TokenEndpoint

	requireTokenError(t, "public htu",
		proxiedToken(t, p, publicToken, secretClientId, s.proof(key, proofSpec{htu: publicToken})), "invalid_dpop_proof")
	issued := proxiedToken(t, p, publicToken, secretClientId, s.proof(key, proofSpec{}))
	require.Equalf(t, http.StatusOK, issued.status, "internal htu: %s", issued.body)
}

func TestDPoPExternalBaseAtTheMutualTlsAlias(t *testing.T) {
	s, p := proxiedScene(t, publicPrefix, func(p *proxy) string { return p.public() }, sceneOptions{mutualTls: true})
	key := newProofKey(t)
	publicAlias := p.public() + "/" + wicket.ProtocolRoutePathsMtlsToken

	tokenAtAlias := func(proof string) reply {
		request, err := http.NewRequest(http.MethodPost, publicAlias, strings.NewReader(passwordRequest(certificateClientId).Encode()))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set(certificateHeader, base64.StdEncoding.EncodeToString(s.certificate.Raw))
		request.Header.Set(wicket.DPoPHeaderName, proof)
		return p.do(t, request)
	}
	issued := tokenAtAlias(s.proof(key, proofSpec{htu: publicAlias}))
	require.Equalf(t, http.StatusOK, issued.status, "alias: %s", issued.body)
	requireTokenError(t, "internal alias htu",
		tokenAtAlias(s.proof(key, proofSpec{htu: s.pipeline.TestServer.URL + "/" + wicket.ProtocolRoutePathsMtlsToken})), "invalid_dpop_proof")
	requireTokenError(t, "public main route htu at the alias",
		tokenAtAlias(s.proof(key, proofSpec{htu: p.public() + integration_common.TokenEndpoint})), "invalid_dpop_proof")
}
