// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// boundCode runs the authorize endpoint for secretClientId with dpop_jkt
// and returns the issued code.
func (s *scene) boundCode(thumbprint string) string {
	s.t.Helper()
	authorization := s.authorize(secretClientId, url.Values{wicket.AuthorizeRequestDPoPJkt: {thumbprint}})
	require.NotNil(s.t, authorization)
	require.NotEmptyf(s.t, authorization.Code(), "error %q", authorization.Error())
	return authorization.Code()
}

// pushedAuthorizationEndpoint is the main route of the pushed authorization
// request endpoint.
func (s *scene) pushedAuthorizationEndpoint() string {
	return s.pipeline.TestServer.URL + "/" + wicket.ProtocolRoutePathsPushedAuthorization
}

// authorizationParameters are the authorization parameters every push
// carries, with extra added.
func authorizationParameters(extra url.Values) url.Values {
	values := url.Values{
		wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
		wicket.AuthorizeRequestScope:        {wicket.StandardScopesOpenId + " " + scopeName},
		wicket.AuthorizeRequestRedirectUri:  {redirectUri},
		wicket.AuthorizeRequestState:        {"state"},
		wicket.AuthorizeRequestNonce:        {"nonce"},
	}
	for name, list := range extra {
		values[name] = list
	}
	return values
}

// push pushes the authorization parameters of secretClientId with extra to
// the pushed authorization request endpoint, with header.
func (s *scene) push(extra url.Values, header http.Header) reply {
	s.t.Helper()
	return s.pushTo(s.pushedAuthorizationEndpoint(), secretClientId, sharedSecret, authorizationParameters(extra), header)
}

// pushTo posts values to endpoint, authenticating clientId with secret, with
// header. The test client certificate is sent while the scene has one.
func (s *scene) pushTo(endpoint string, clientId string, secret string, values url.Values, header http.Header) reply {
	s.t.Helper()
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	require.NoError(s.t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, list := range header {
		for _, value := range list {
			request.Header.Add(name, value)
		}
	}
	if s.certificate != nil {
		request.Header.Set(certificateHeader, base64.StdEncoding.EncodeToString(s.certificate.Raw))
	}
	request.SetBasicAuth(url.QueryEscape(clientId), url.QueryEscape(secret))
	return s.do(request)
}

// pushedCode pushes dpop_jkt and returns the code the authorize endpoint
// issues for the request_uri.
func (s *scene) pushedCode(thumbprint string, header http.Header) string {
	s.t.Helper()
	return s.codeFor(secretClientId, s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: {thumbprint}}, header))
}

// codeFor requires pushed to be a successful push of clientId and returns
// the code the authorize endpoint issues for its request_uri.
func (s *scene) codeFor(clientId string, pushed reply) string {
	s.t.Helper()
	require.Equalf(s.t, http.StatusCreated, pushed.status, "push: %s", pushed.body)
	requestUri := pushed.field("request_uri")
	require.NotEmpty(s.t, requestUri)
	require.NoError(s.t, s.pipeline.Login(subjectId))
	entry := s.pipeline.RequestAuthorizationEndpoint(&integration_common.AuthorizeUrl{
		ClientId: clientId,
		Extra:    url.Values{wicket.AuthorizeRequestRequestUri: {requestUri}},
	})
	require.NotNil(s.t, entry)
	require.NotEmptyf(s.t, entry.Code(), "error %q", entry.Error())
	return entry.Code()
}

// pushProof signs a proof for the main route of the pushed authorization
// request endpoint with key, as spec says.
func (s *scene) pushProof(key proofKey, spec proofSpec) string {
	s.t.Helper()
	if spec.htu == "" {
		spec.htu = s.pushedAuthorizationEndpoint()
	}
	return s.proof(key, spec)
}

// dpopHeader carries proofs in one DPoP header field each.
func dpopHeader(proofs ...string) http.Header {
	return http.Header{wicket.DPoPHeaderName: proofs}
}

// requestObject signs a request object of requestObjectClientId carrying
// the authorization parameters and claims.
func (s *scene) requestObject(claims map[string]any) string {
	s.t.Helper()
	payload := map[string]any{
		"iss":           requestObjectClientId,
		"aud":           s.pipeline.TestServer.URL,
		"exp":           time.Now().Add(time.Minute).Unix(),
		"client_id":     requestObjectClientId,
		"response_type": wicket.ResponseTypesCode,
		"scope":         wicket.StandardScopesOpenId + " " + scopeName,
		"redirect_uri":  redirectUri,
		"state":         "state",
		"nonce":         "nonce",
	}
	for name, value := range claims {
		payload[name] = value
	}
	header := map[string]any{"alg": "ES256", "typ": "oauth-authz-req+jwt", "kid": requestObjectKeyId}
	return signWith(s.t, s.requestObjectKey.private, header, payload)
}

// pushRequestObject pushes requestObject by value for requestObjectClientId,
// with extra form parameters and header.
func (s *scene) pushRequestObject(requestObject string, extra url.Values, header http.Header) reply {
	s.t.Helper()
	values := url.Values{wicket.AuthorizeRequestRequest: {requestObject}}
	for name, list := range extra {
		values[name] = list
	}
	return s.pushTo(s.pushedAuthorizationEndpoint(), requestObjectClientId, sharedSecret, values, header)
}

// requireBoundTo requires the codes next returns, redeemed by clientId, to
// be bound to key: a proof of another key or no proof burns the code, the
// key's proof receives cnf.jkt. Each check takes a fresh code from next.
func (s *scene) requireBoundTo(name string, clientId string, key proofKey, next func() string) {
	s.t.Helper()
	other := newProofKey(s.t)
	requireError(s.t, name+": other key", s.token(codeRequest(clientId, next()), s.proof(other, proofSpec{})), "invalid_grant")
	requireError(s.t, name+": no proof", s.token(codeRequest(clientId, next())), "invalid_grant")
	cnf := s.requireIssued(name+": bound key", s.token(codeRequest(clientId, next()), s.proof(key, proofSpec{})), false)
	require.Equalf(s.t, map[string]any{"jkt": key.thumbprint()}, cnf, "%s", name)
}

// requirePushError requires r to be the 400 error response of a push.
func requirePushError(t *testing.T, name string, r reply, code string, description string) {
	t.Helper()
	require.Equalf(t, http.StatusBadRequest, r.status, "%s: body %s", name, r.body)
	require.Equalf(t, code, r.field("error"), "%s: body %s", name, r.body)
	require.Equalf(t, description, r.field("error_description"), "%s: body %s", name, r.body)
	require.Emptyf(t, r.field("request_uri"), "%s: body %s", name, r.body)
	require.Truef(t, strings.HasPrefix(r.header.Get("Content-Type"), "application/json"), "%s: %s", name, r.header.Get("Content-Type"))
}

func TestDPoPKeyThumbprintBindsTheAuthorizationCode(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	other := newProofKey(t)

	t.Run("matching key", func(t *testing.T) {
		code := s.boundCode(key.thumbprint())
		r := s.token(codeRequest(secretClientId, code), s.proof(key, proofSpec{}))
		cnf := s.requireIssued("matching key", r, false)
		require.Equal(t, map[string]any{"jkt": key.thumbprint()}, cnf)
	})
	t.Run("other key burns the code", func(t *testing.T) {
		code := s.boundCode(key.thumbprint())
		requireError(t, "other key", s.token(codeRequest(secretClientId, code), s.proof(other, proofSpec{})), "invalid_grant")
		requireError(t, "retry with the bound key", s.token(codeRequest(secretClientId, code), s.proof(key, proofSpec{})), "invalid_grant")
	})
	t.Run("no proof", func(t *testing.T) {
		code := s.boundCode(key.thumbprint())
		requireError(t, "no proof", s.token(codeRequest(secretClientId, code)), "invalid_grant")
	})
	t.Run("unbound code redeems as before", func(t *testing.T) {
		code := s.authorizationCode(secretClientId)
		require.Nil(t, s.requireIssued("unbound", s.token(codeRequest(secretClientId, code)), false))
	})
	t.Run("malformed dpop_jkt", func(t *testing.T) {
		for name, value := range map[string]string{
			"short":  key.thumbprint()[:42],
			"padded": key.thumbprint() + "=",
			"hex":    strings.Repeat("a", 64),
		} {
			s.pipeline.ErrorWasCalled = false
			s.pipeline.ErrorMessage = nil
			authorization := s.authorize(secretClientId, url.Values{wicket.AuthorizeRequestDPoPJkt: {value}})
			require.Nilf(t, authorization, "%s: code delivered to the client", name)
			require.Truef(t, s.pipeline.ErrorWasCalled, "%s: error page not shown", name)
			require.NotNilf(t, s.pipeline.ErrorMessage, "%s", name)
			require.Equalf(t, "invalid_request", s.pipeline.ErrorMessage.Error, "%s", name)
			require.Equalf(t, "Invalid dpop_jkt", s.pipeline.ErrorMessage.ErrorDescription, "%s", name)
		}
	})
}

func TestDPoPKeyThumbprintIgnoredWhileDPoPIsNotEnabled(t *testing.T) {
	s := newScene(t, sceneOptions{})
	for _, value := range []string{newProofKey(t).thumbprint(), "anything"} {
		code := s.boundCode(value)
		require.Nil(t, s.requireIssued(value, s.token(codeRequest(secretClientId, code)), false))
	}
}

func TestDPoPKeyThumbprintThroughPushedAuthorization(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true})
	key := newProofKey(t)
	other := newProofKey(t)

	t.Run("matching key", func(t *testing.T) {
		code := s.pushedCode(key.thumbprint(), nil)
		cnf := s.requireIssued("pushed match", s.token(codeRequest(secretClientId, code), s.proof(key, proofSpec{})), false)
		require.Equal(t, map[string]any{"jkt": key.thumbprint()}, cnf)
	})
	t.Run("other key", func(t *testing.T) {
		code := s.pushedCode(key.thumbprint(), nil)
		requireError(t, "pushed other key", s.token(codeRequest(secretClientId, code), s.proof(other, proofSpec{})), "invalid_grant")
	})
	t.Run("no proof", func(t *testing.T) {
		code := s.pushedCode(key.thumbprint(), nil)
		requireError(t, "pushed no proof", s.token(codeRequest(secretClientId, code)), "invalid_grant")
	})
	t.Run("malformed dpop_jkt refused when pushed", func(t *testing.T) {
		r := s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: {"not-a-thumbprint"}}, nil)
		require.Equalf(t, http.StatusBadRequest, r.status, "body %s", r.body)
		require.Equal(t, "invalid_request", r.field("error"))
		require.Equal(t, "Invalid dpop_jkt", r.field("error_description"))
	})
}

// The cases below follow RFC 9449 section 10.1: an authorization server
// supporting PAR and DPoP checks a DPoP proof sent with the push, binds the
// authorization code to its key as if dpop_jkt had been pushed, and refuses
// a dpop_jkt naming another key. They replace the earlier expectation that
// the header is ignored.

func TestDPoPProofOnThePushBindsTheAuthorizationCode(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true})
	key := newProofKey(t)
	other := newProofKey(t)

	t.Run("proof without dpop_jkt", func(t *testing.T) {
		before := s.registry.registers.Load()
		s.requireBoundTo("header", secretClientId, key, func() string {
			return s.codeFor(secretClientId, s.push(nil, dpopHeader(s.pushProof(key, proofSpec{}))))
		})
		// Each push registered its proof, each redemption with a proof its
		// own.
		require.EqualValues(t, before+3+2, s.registry.registers.Load())
	})
	t.Run("proof with the same dpop_jkt", func(t *testing.T) {
		s.requireBoundTo("form", secretClientId, key, func() string {
			return s.codeFor(secretClientId, s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: {key.thumbprint()}}, dpopHeader(s.pushProof(key, proofSpec{}))))
		})
	})
	t.Run("proof with another dpop_jkt", func(t *testing.T) {
		proof := s.pushProof(key, proofSpec{})
		before := s.registry.registers.Load()
		r := s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: {other.thumbprint()}}, dpopHeader(proof))
		requirePushError(t, "mismatch", r, "invalid_request", "dpop_jkt does not match the DPoP proof")
		require.Equal(t, before, s.registry.registers.Load(), "proof registered for a refused push")
		// The proof identifier was not consumed.
		s.codeFor(secretClientId, s.push(nil, dpopHeader(proof)))
	})
	t.Run("malformed dpop_jkt is reported first", func(t *testing.T) {
		for name, values := range map[string][]string{
			"not a thumbprint": {"not-a-thumbprint"},
			"empty":            {""},
			"two values":       {key.thumbprint(), key.thumbprint()},
		} {
			before := s.registry.registers.Load()
			r := s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: values}, dpopHeader(s.pushProof(key, proofSpec{})))
			requirePushError(t, name, r, "invalid_request", "Invalid dpop_jkt")
			require.Equalf(t, before, s.registry.registers.Load(), "%s: proof registered", name)
		}
	})
	t.Run("request object without dpop_jkt", func(t *testing.T) {
		s.requireBoundTo("request object", requestObjectClientId, key, func() string {
			return s.codeFor(requestObjectClientId, s.pushRequestObject(s.requestObject(nil), nil, dpopHeader(s.pushProof(key, proofSpec{}))))
		})
	})
	t.Run("request object with the same dpop_jkt", func(t *testing.T) {
		s.requireBoundTo("request object match", requestObjectClientId, key, func() string {
			requestObject := s.requestObject(map[string]any{wicket.AuthorizeRequestDPoPJkt: key.thumbprint()})
			return s.codeFor(requestObjectClientId, s.pushRequestObject(requestObject, nil, dpopHeader(s.pushProof(key, proofSpec{}))))
		})
	})
	t.Run("request object with another dpop_jkt", func(t *testing.T) {
		requestObject := s.requestObject(map[string]any{wicket.AuthorizeRequestDPoPJkt: other.thumbprint()})
		before := s.registry.registers.Load()
		for name, extra := range map[string]url.Values{
			"form without dpop_jkt":          nil,
			"form with the proof's dpop_jkt": {wicket.AuthorizeRequestDPoPJkt: {key.thumbprint()}},
		} {
			r := s.pushRequestObject(requestObject, extra, dpopHeader(s.pushProof(key, proofSpec{})))
			requirePushError(t, name, r, "invalid_request", "dpop_jkt does not match the DPoP proof")
		}
		require.Equal(t, before, s.registry.registers.Load(), "proof registered for a refused push")
	})
	t.Run("request object dpop_jkt without a proof binds as before", func(t *testing.T) {
		s.requireBoundTo("request object without proof", requestObjectClientId, other, func() string {
			requestObject := s.requestObject(map[string]any{wicket.AuthorizeRequestDPoPJkt: other.thumbprint()})
			return s.codeFor(requestObjectClientId, s.pushRequestObject(requestObject, nil, nil))
		})
	})
}

func TestDPoPProofOnThePushIsChecked(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true})
	key := newProofKey(t)
	other := newProofKey(t)

	invalid := map[string][]string{
		"signature of another key":  {s.pushProof(key, proofSpec{signer: other.private})},
		"htm":                       {s.pushProof(key, proofSpec{htm: http.MethodGet})},
		"htu of the token endpoint": {s.proof(key, proofSpec{})},
		"expired":                   {s.pushProof(key, proofSpec{iat: time.Now().Add(-time.Hour)})},
		"two DPoP header fields":    {s.pushProof(key, proofSpec{}), s.pushProof(key, proofSpec{})},
		"algorithm not configured":  {s.pushProof(key, proofSpec{alg: "RS256"})},
		"not a proof":               {"not a proof"},
	}
	for name, proofs := range invalid {
		t.Run(name, func(t *testing.T) {
			before := s.registry.registers.Load()
			r := s.push(url.Values{wicket.AuthorizeRequestDPoPJkt: {key.thumbprint()}}, dpopHeader(proofs...))
			requirePushError(t, name, r, "invalid_dpop_proof", "")
			require.Equal(t, before, s.registry.registers.Load())
		})
	}
	t.Run("invalid proof is refused before client authentication", func(t *testing.T) {
		values := authorizationParameters(nil)
		r := s.pushTo(s.pushedAuthorizationEndpoint(), secretClientId, "wrong", values, dpopHeader(s.pushProof(key, proofSpec{htm: http.MethodGet})))
		requirePushError(t, "invalid proof and credentials", r, "invalid_dpop_proof", "")
	})
	t.Run("replayed proof", func(t *testing.T) {
		proof := s.pushProof(key, proofSpec{})
		s.codeFor(secretClientId, s.push(nil, dpopHeader(proof)))
		requirePushError(t, "replay", s.push(nil, dpopHeader(proof)), "invalid_dpop_proof", "")
	})
	t.Run("proof identifiers are shared with the token endpoint", func(t *testing.T) {
		jti := "shared-" + key.thumbprint()
		s.codeFor(secretClientId, s.push(nil, dpopHeader(s.pushProof(key, proofSpec{jti: jti}))))
		requireError(t, "same jti at the token endpoint", s.token(passwordRequest(secretClientId), s.proof(key, proofSpec{jti: jti})), "invalid_dpop_proof")
	})
	t.Run("client authentication failure registers nothing", func(t *testing.T) {
		proof := s.pushProof(key, proofSpec{})
		before := s.registry.registers.Load()
		r := s.pushTo(s.pushedAuthorizationEndpoint(), secretClientId, "wrong", authorizationParameters(nil), dpopHeader(proof))
		require.Equalf(t, http.StatusUnauthorized, r.status, "body %s", r.body)
		require.Equal(t, "invalid_client", r.field("error"))
		require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))
		require.Equal(t, before, s.registry.registers.Load())
		// The proof is still unused.
		s.codeFor(secretClientId, s.push(nil, dpopHeader(proof)))
	})
	t.Run("a client requiring DPoP need not present a proof on the push", func(t *testing.T) {
		values := authorizationParameters(nil)
		r := s.pushTo(s.pushedAuthorizationEndpoint(), requiredClientId, sharedSecret, values, nil)
		s.codeFor(requiredClientId, r)
	})
	t.Run("without a header the push is unchanged", func(t *testing.T) {
		before := s.registry.registers.Load()
		code := s.codeFor(secretClientId, s.push(nil, nil))
		require.Equal(t, before, s.registry.registers.Load())
		require.Nil(t, s.requireIssued("unbound", s.token(codeRequest(secretClientId, code)), false))
	})
}

func TestDPoPProofOnThePushRegistryFailureIsAServerError(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true, registry: failingRegistry{err: errors.New("store down")}})
	r := s.push(nil, dpopHeader(s.pushProof(newProofKey(t), proofSpec{})))
	requireFixedServerError(t, "registry fails", r)
}

func TestDPoPProofOnThePushAtTheMutualTlsAlias(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true, mutualTls: true})
	key := newProofKey(t)
	alias := s.pipeline.TestServer.URL + "/" + wicket.ProtocolRoutePathsMtlsPushedAuthorization
	pushAtAlias := func(header http.Header) reply {
		return s.pushTo(alias, secretClientId, sharedSecret, authorizationParameters(nil), header)
	}

	s.requireBoundTo("alias", secretClientId, key, func() string {
		return s.codeFor(secretClientId, pushAtAlias(dpopHeader(s.pushProof(key, proofSpec{htu: alias}))))
	})
	requirePushError(t, "main route htu at the alias", pushAtAlias(dpopHeader(s.pushProof(key, proofSpec{}))), "invalid_dpop_proof", "")
	requirePushError(t, "alias htu at the main route", s.push(nil, dpopHeader(s.pushProof(key, proofSpec{htu: alias}))), "invalid_dpop_proof", "")
	requirePushError(t, "mismatch at the alias", s.pushTo(alias, secretClientId, sharedSecret,
		authorizationParameters(url.Values{wicket.AuthorizeRequestDPoPJkt: {newProofKey(t).thumbprint()}}),
		dpopHeader(s.pushProof(key, proofSpec{htu: alias}))), "invalid_request", "dpop_jkt does not match the DPoP proof")
}

func TestDPoPProofOnThePushWithServerNonces(t *testing.T) {
	source := &switchingNonceKeys{keys: nonceKeys(t, nonceKey("k1", 1))}
	s := newScene(t, sceneOptions{enable: true, pushedAuthorization: true, nonceKeys: source})
	key := newProofKey(t)

	t.Run("challenge and retry", func(t *testing.T) {
		before := s.registry.registers.Load()
		challenge := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{})))
		requirePushError(t, "no nonce", challenge, "use_dpop_nonce", "DPoP proof must carry the server nonce")
		nonce := challenge.header.Get(wicket.DPoPNonceHeaderName)
		require.NotEmpty(t, nonce)
		require.Equal(t, before, s.registry.registers.Load())

		pushed := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{extra: map[string]any{"nonce": nonce}})))
		require.NotEmpty(t, pushed.header.Get(wicket.DPoPNonceHeaderName), "success without a fresh nonce")
		code := s.codeFor(secretClientId, pushed)

		// The nonce of the push endpoint is accepted by the token endpoint.
		cnf := s.requireIssued("redeem", s.token(codeRequest(secretClientId, code), s.proof(key, withNonce(nonce))), false)
		require.Equal(t, map[string]any{"jkt": key.thumbprint()}, cnf)
	})
	t.Run("nonce of the token endpoint", func(t *testing.T) {
		nonce := requireUseNonce(t, "token endpoint challenge", s.token(passwordRequest(secretClientId), s.proof(key, proofSpec{})))
		s.codeFor(secretClientId, s.push(nil, dpopHeader(s.pushProof(key, proofSpec{extra: map[string]any{"nonce": nonce}}))))
	})
	t.Run("invalid nonce", func(t *testing.T) {
		r := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{extra: map[string]any{"nonce": "garbage"}})))
		requirePushError(t, "invalid nonce", r, "use_dpop_nonce", "DPoP proof must carry the server nonce")
		require.NotEmpty(t, r.header.Get(wicket.DPoPNonceHeaderName))
	})
	t.Run("invalid proof carries a nonce", func(t *testing.T) {
		r := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{htm: http.MethodGet})))
		requirePushError(t, "invalid proof", r, "invalid_dpop_proof", "")
		require.NotEmpty(t, r.header.Get(wicket.DPoPNonceHeaderName))
	})
	t.Run("client authentication failure carries a nonce", func(t *testing.T) {
		nonce := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{}))).header.Get(wicket.DPoPNonceHeaderName)
		before := s.registry.registers.Load()
		r := s.pushTo(s.pushedAuthorizationEndpoint(), secretClientId, "wrong", authorizationParameters(nil),
			dpopHeader(s.pushProof(key, proofSpec{extra: map[string]any{"nonce": nonce}})))
		require.Equalf(t, http.StatusUnauthorized, r.status, "body %s", r.body)
		require.NotEmpty(t, r.header.Get(wicket.DPoPNonceHeaderName))
		require.Equal(t, before, s.registry.registers.Load())
	})
	t.Run("without a header no nonce is sent", func(t *testing.T) {
		r := s.push(nil, nil)
		require.Equalf(t, http.StatusCreated, r.status, "body %s", r.body)
		require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))
	})
	t.Run("unusable nonce keys", func(t *testing.T) {
		source.broken.Store(true)
		defer source.broken.Store(false)
		r := s.push(nil, dpopHeader(s.pushProof(key, proofSpec{})))
		requireFixedServerError(t, "key source fails", r)
		require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))
	})
}

func TestDPoPHeaderOnThePushIgnoredWhileDPoPIsNotEnabled(t *testing.T) {
	s := newScene(t, sceneOptions{pushedAuthorization: true})
	key := newProofKey(t)
	for name, proofs := range map[string][]string{
		"valid proof":    {s.pushProof(key, proofSpec{})},
		"invalid proofs": {s.pushProof(key, proofSpec{htm: http.MethodGet}), "not a proof"},
	} {
		code := s.codeFor(secretClientId, s.push(nil, dpopHeader(proofs...)))
		require.Nilf(t, s.requireIssued(name, s.token(codeRequest(secretClientId, code), s.proof(key, proofSpec{})), false), "%s", name)
	}
	require.Zero(t, s.registry.registers.Load())
}
