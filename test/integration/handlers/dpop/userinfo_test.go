// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// The challenges a scene answers with; it accepts ES256 and PS256 proofs.
const (
	challengeInvalidProof   = `DPoP error="invalid_dpop_proof", algs="ES256 PS256"`
	challengeInvalidToken   = `DPoP error="invalid_token", algs="ES256 PS256"`
	challengeInvalidRequest = `DPoP error="invalid_request", algs="ES256 PS256"`
	challengeExpiredToken   = `DPoP error="invalid_token", error_description="The access token expired", algs="ES256 PS256"`
)

func (s *scene) userInfoEndpoint() string {
	return s.pipeline.TestServer.URL + integration_common.UserInfoEndpoint
}

// tokenHash is the ath of token, computed by the test itself.
func tokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// userInfoProof signs a GET proof for the userinfo endpoint carrying the
// ath of token; spec overrides fields as for proof.
func (s *scene) userInfoProof(key proofKey, token string, spec proofSpec) string {
	s.t.Helper()
	if spec.htm == "" {
		spec.htm = http.MethodGet
	}
	if spec.htu == "" {
		spec.htu = s.userInfoEndpoint()
	}
	extra := map[string]any{"ath": tokenHash(token)}
	for name, value := range spec.extra {
		extra[name] = value
	}
	spec.extra = extra
	return s.proof(key, spec)
}

// userInfoRequest describes one userinfo call.
type userInfoRequest struct {
	// authorization is the whole Authorization header; empty sends none.
	authorization string
	proofs        []string
	// form, when set, is posted as the form body.
	form url.Values
	// withCertificate presents the scene's client certificate.
	withCertificate bool
}

func (s *scene) userInfo(call userInfoRequest) reply {
	s.t.Helper()
	method := http.MethodGet
	var body *strings.Reader
	if call.form != nil {
		method = http.MethodPost
		body = strings.NewReader(call.form.Encode())
	} else {
		body = strings.NewReader("")
	}
	request, err := http.NewRequest(method, s.userInfoEndpoint(), body)
	require.NoError(s.t, err)
	if call.form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if call.authorization != "" {
		request.Header.Set("Authorization", call.authorization)
	}
	for _, proof := range call.proofs {
		request.Header.Add(wicket.DPoPHeaderName, proof)
	}
	if call.withCertificate && s.certificate != nil {
		request.Header.Set(certificateHeader, base64.StdEncoding.EncodeToString(s.certificate.Raw))
	}
	return s.do(request)
}

// dpopCall presents token with the DPoP scheme and a valid proof of key.
func (s *scene) dpopCall(key proofKey, token string) reply {
	s.t.Helper()
	return s.userInfo(userInfoRequest{authorization: "DPoP " + token, proofs: []string{s.userInfoProof(key, token, proofSpec{})}})
}

func requireUserInfo(t *testing.T, name string, r reply) {
	t.Helper()
	require.Equalf(t, http.StatusOK, r.status, "%s: body %s header %v", name, r.body, r.header)
	require.Equalf(t, subjectId, r.field("sub"), "%s: body %s", name, r.body)
}

// requireChallenge asserts the exact DPoP challenge on the wire.
func requireChallenge(t *testing.T, name string, r reply, status int, challenge string) {
	t.Helper()
	require.Equalf(t, status, r.status, "%s: body %s header %v", name, r.body, r.header)
	require.Equalf(t, []string{challenge}, r.header.Values("WWW-Authenticate"), "%s", name)
	require.Equalf(t, "no-store", r.header.Get("Cache-Control"), "%s", name)
	require.Emptyf(t, r.body, "%s", name)
}

// storeUserInfoReference places a reference access token for bob issued to
// referenceClientId carrying the given cnf claim values, the way a token
// store adapter may hand them back.
func (s *scene) storeUserInfoReference(handle string, creation time.Time, cnf ...any) {
	s.t.Helper()
	tokenClaims := []*claimspkg.Claim{
		claimspkg.NewClaim(claimspkg.WithClaimType(wicket.JwtClaimTypesSubject), claimspkg.WithClaimValue(subjectId)),
		claimspkg.NewClaim(claimspkg.WithClaimType(wicket.JwtClaimTypesClientId), claimspkg.WithClaimValue(referenceClientId)),
		claimspkg.NewClaim(claimspkg.WithClaimType(wicket.JwtClaimTypesScope), claimspkg.WithClaimValue(wicket.StandardScopesOpenId)),
		claimspkg.NewClaim(claimspkg.WithClaimType(wicket.JwtClaimTypesScope), claimspkg.WithClaimValue(scopeName)),
	}
	for _, value := range cnf {
		tokenClaims = append(tokenClaims,
			claimspkg.NewClaim(claimspkg.WithClaimType(wicket.JwtClaimTypesConfirmation), claimspkg.WithClaimValue(value)))
	}
	token := &storage_models.Token{
		Issuer:          s.pipeline.TestServer.URL,
		Audiences:       []string{apiName},
		CreationTime:    creation.UTC(),
		Lifetime:        3600,
		Type:            wicket.TokenTypesAccessToken,
		ClientId:        referenceClientId,
		AccessTokenType: wicket.AccessTokenTypeReference,
		Claims:          tokenClaims,
	}
	require.NoError(s.t, s.referenceTokens.StoreReferenceToken(context.Background(), storage.HandleKey(storage.HandleKindReferenceToken, handle), token))
}

// issue returns an access token issued to clientId by the password grant,
// bound to key when key is not nil.
func (s *scene) issue(clientId string, key *proofKey) string {
	s.t.Helper()
	var proofs []string
	if key != nil {
		proofs = append(proofs, s.proof(*key, proofSpec{}))
	}
	r := s.token(passwordRequest(clientId), proofs...)
	require.Equalf(s.t, http.StatusOK, r.status, "issue: %s", r.body)
	token := r.field("access_token")
	require.NotEmpty(s.t, token)
	return token
}

func TestUserInfoAcceptsDPoPBoundTokens(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)

	t.Run("bound JWT", func(t *testing.T) {
		token := s.issue(secretClientId, &key)
		requireUserInfo(t, "bound JWT", s.dpopCall(key, token))
	})
	t.Run("bound reference token", func(t *testing.T) {
		token := s.issue(referenceClientId, &key)
		require.Len(t, strings.Split(token, "."), 1)
		requireUserInfo(t, "bound reference", s.dpopCall(key, token))
	})
	t.Run("scheme in lower case", func(t *testing.T) {
		token := s.issue(secretClientId, &key)
		requireUserInfo(t, "lower case", s.userInfo(userInfoRequest{
			authorization: "dpop " + token, proofs: []string{s.userInfoProof(key, token, proofSpec{})},
		}))
	})
	t.Run("claims as for a bearer token", func(t *testing.T) {
		bound := s.dpopCall(key, s.issue(secretClientId, &key))
		unbound := s.userInfo(userInfoRequest{authorization: "Bearer " + s.issue(secretClientId, nil)})
		requireUserInfo(t, "bound", bound)
		requireUserInfo(t, "unbound", unbound)
		require.JSONEq(t, unbound.body, bound.body)
	})
	t.Run("POST without a form token", func(t *testing.T) {
		token := s.issue(secretClientId, &key)
		r := s.userInfo(userInfoRequest{
			authorization: "DPoP " + token,
			proofs:        []string{s.userInfoProof(key, token, proofSpec{htm: http.MethodPost})},
			form:          url.Values{"other": {"x"}},
		})
		requireUserInfo(t, "POST", r)
	})
	t.Run("JSON text confirmation", func(t *testing.T) {
		s.storeUserInfoReference("json-text-bound", time.Now(), `{"jkt":"`+key.thumbprint()+`"}`)
		requireUserInfo(t, "DPoP", s.dpopCall(key, "json-text-bound"))
		requireChallenge(t, "bearer", s.userInfo(userInfoRequest{authorization: "Bearer json-text-bound"}),
			http.StatusUnauthorized, challengeInvalidToken)
	})
}

func TestUserInfoRejectsInvalidDPoPRequests(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	other := newProofKey(t)
	token := s.issue(secretClientId, &key)
	unbound := s.issue(secretClientId, nil)
	dpopWith := func(proofs ...string) userInfoRequest {
		return userInfoRequest{authorization: "DPoP " + token, proofs: proofs}
	}

	cases := map[string]struct {
		call      userInfoRequest
		status    int
		challenge string
	}{
		"ath of another token":    {call: dpopWith(s.userInfoProof(key, unbound, proofSpec{})), status: 401, challenge: challengeInvalidProof},
		"ath missing":             {call: dpopWith(s.userInfoProof(key, token, proofSpec{extra: map[string]any{"ath": nil}})), status: 401, challenge: challengeInvalidProof},
		"ath not a string":        {call: dpopWith(s.userInfoProof(key, token, proofSpec{extra: map[string]any{"ath": 12}})), status: 401, challenge: challengeInvalidProof},
		"htm POST":                {call: dpopWith(s.userInfoProof(key, token, proofSpec{htm: http.MethodPost})), status: 401, challenge: challengeInvalidProof},
		"htu token endpoint":      {call: dpopWith(s.userInfoProof(key, token, proofSpec{htu: s.tokenEndpoint()})), status: 401, challenge: challengeInvalidProof},
		"no proof":                {call: dpopWith(), status: 401, challenge: challengeInvalidProof},
		"two proofs":              {call: dpopWith(s.userInfoProof(key, token, proofSpec{}), s.userInfoProof(key, token, proofSpec{})), status: 401, challenge: challengeInvalidProof},
		"proof of another key":    {call: dpopWith(s.userInfoProof(other, token, proofSpec{})), status: 401, challenge: challengeInvalidToken},
		"unbound token":           {call: userInfoRequest{authorization: "DPoP " + unbound, proofs: []string{s.userInfoProof(key, unbound, proofSpec{})}}, status: 401, challenge: challengeInvalidToken},
		"invalid token":           {call: userInfoRequest{authorization: "DPoP not-a-token", proofs: []string{s.userInfoProof(key, "not-a-token", proofSpec{})}}, status: 401, challenge: challengeInvalidToken},
		"bound token as bearer":   {call: userInfoRequest{authorization: "Bearer " + token}, status: 401, challenge: challengeInvalidToken},
		"bearer with a proof":     {call: userInfoRequest{authorization: "Bearer " + token, proofs: []string{s.userInfoProof(key, token, proofSpec{})}}, status: 401, challenge: challengeInvalidToken},
		"bound token in the form": {call: userInfoRequest{form: url.Values{"access_token": {token}}}, status: 401, challenge: challengeInvalidToken},
		"scheme without token":    {call: userInfoRequest{authorization: "DPoP", proofs: []string{s.userInfoProof(key, token, proofSpec{})}}, status: 400, challenge: challengeInvalidRequest},
		"token with a space":      {call: userInfoRequest{authorization: "DPoP " + token + " x", proofs: []string{s.userInfoProof(key, token, proofSpec{})}}, status: 400, challenge: challengeInvalidRequest},
		"token also in the form":  {call: userInfoRequest{authorization: "DPoP " + token, proofs: []string{s.userInfoProof(key, token, proofSpec{htm: http.MethodPost})}, form: url.Values{"access_token": {token}}}, status: 400, challenge: challengeInvalidRequest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			before := s.registry.registers.Load()
			requireChallenge(t, name, s.userInfo(tc.call), tc.status, tc.challenge)
			require.Equalf(t, before, s.registry.registers.Load(), "%s: a rejected request registered its proof", name)
		})
	}

	t.Run("unbound token as bearer with a proof", func(t *testing.T) {
		r := s.userInfo(userInfoRequest{authorization: "Bearer " + unbound, proofs: []string{s.userInfoProof(key, unbound, proofSpec{})}})
		requireUserInfo(t, "unbound bearer", r)
	})
}

func TestUserInfoRejectsAReplayedProof(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	token := s.issue(secretClientId, &key)
	proof := s.userInfoProof(key, token, proofSpec{})
	call := userInfoRequest{authorization: "DPoP " + token, proofs: []string{proof}}

	requireUserInfo(t, "first", s.userInfo(call))
	requireChallenge(t, "replay", s.userInfo(call), http.StatusUnauthorized, challengeInvalidProof)
}

func TestUserInfoRejectsMalformedConfirmations(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	cases := map[string][]any{
		"broken JSON text":  {`{"jkt":`},
		"numeric jkt":       {map[string]any{"jkt": 12.0}},
		"empty jkt":         {map[string]any{"jkt": ""}},
		"two confirmations": {map[string]any{"jkt": key.thumbprint()}, map[string]any{"jkt": key.thumbprint()}},
	}
	for name, cnf := range cases {
		t.Run(name, func(t *testing.T) {
			handle := "malformed-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), cnf...)
			requireChallenge(t, name+" DPoP", s.dpopCall(key, handle), http.StatusUnauthorized, challengeInvalidToken)
			requireChallenge(t, name+" bearer", s.userInfo(userInfoRequest{authorization: "Bearer " + handle}),
				http.StatusUnauthorized, challengeInvalidToken)
		})
	}
}

func TestUserInfoAnswersAnExpiredDPoPToken(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	s.storeUserInfoReference("expired-bound", time.Now().Add(-2*time.Hour), map[string]any{"jkt": key.thumbprint()})
	requireChallenge(t, "expired", s.dpopCall(key, "expired-bound"), http.StatusUnauthorized, challengeExpiredToken)
}

func TestUserInfoChecksBothBindings(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, mutualTls: true})
	key := newProofKey(t)
	s.storeUserInfoReference("double-bound", time.Now(), map[string]any{
		"jkt":      key.thumbprint(),
		"x5t#S256": certificateThumbprint(s),
	})

	proof := s.userInfoProof(key, "double-bound", proofSpec{})
	before := s.registry.registers.Load()
	r := s.userInfo(userInfoRequest{authorization: "DPoP double-bound", proofs: []string{proof}})
	requireChallenge(t, "without certificate", r, http.StatusUnauthorized, challengeInvalidToken)
	require.Equal(t, before, s.registry.registers.Load(), "a certificate mismatch registered the proof")

	// The refused proof was not registered, so it is still accepted.
	r = s.userInfo(userInfoRequest{authorization: "DPoP double-bound", proofs: []string{proof}, withCertificate: true})
	requireUserInfo(t, "with certificate", r)
}

func certificateThumbprint(s *scene) string {
	digest := sha256.Sum256(s.certificate.Raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func TestUserInfoRegistryFailureIsAServerError(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, registry: failingRegistry{err: errors.New("registry down")}})
	key := newProofKey(t)
	s.storeUserInfoReference("registry-failure", time.Now(), map[string]any{"jkt": key.thumbprint()})
	r := s.dpopCall(key, "registry-failure")
	requireFixedServerError(t, "registry failure", r)
	require.NotContains(t, r.body, subjectId)
}

// challengeUseNonce is the challenge answering a userinfo proof without an
// accepted server nonce.
const challengeUseNonce = `DPoP error="use_dpop_nonce", error_description="DPoP proof must carry the server nonce", algs="ES256 PS256"`

// requireUserInfoUseNonce asserts the use_dpop_nonce challenge and returns
// the fresh nonce it carries.
func requireUserInfoUseNonce(t *testing.T, name string, r reply) string {
	t.Helper()
	requireChallenge(t, name, r, http.StatusUnauthorized, challengeUseNonce)
	nonce := r.header.Get(wicket.DPoPNonceHeaderName)
	require.NotEmptyf(t, nonce, "%s: no DPoP-Nonce header", name)
	return nonce
}

// nonceCall presents the token stored under handle with the DPoP scheme and
// a proof of key carrying extra.
func (s *scene) nonceCall(key proofKey, handle string, extra map[string]any) reply {
	s.t.Helper()
	return s.userInfo(userInfoRequest{
		authorization: "DPoP " + handle, proofs: []string{s.userInfoProof(key, handle, proofSpec{extra: extra})},
	})
}

func TestUserInfoServerNonceChallengeAndRetry(t *testing.T) {
	keys := nonceKeys(t, nonceKey("k1", 1))
	s := newScene(t, sceneOptions{enable: true, nonceKeys: keys})
	key := newProofKey(t)
	s.storeUserInfoReference("nonce-bound", time.Now(), map[string]any{"jkt": key.thumbprint()})

	// A proof without a nonce is challenged; its identifier is not
	// registered.
	before := s.registry.registers.Load()
	nonce := requireUserInfoUseNonce(t, "no nonce", s.nonceCall(key, "nonce-bound", nil))
	require.Equal(t, before, s.registry.registers.Load(), "a challenged proof was registered")

	// The retry with the nonce succeeds, without a nonce in the response.
	r := s.nonceCall(key, "nonce-bound", map[string]any{"nonce": nonce})
	requireUserInfo(t, "retry", r)
	require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))
	require.Equal(t, before+1, s.registry.registers.Load())

	// A refused nonce is challenged with a fresh one.
	surface := s.surface()
	for name, refused := range map[string]string{
		"expired":     s.nonceIssuedBy(keys, surface, time.Now().Add(-10*time.Minute)),
		"forged":      s.nonceIssuedBy(nonceKeys(t, nonceKey("k1", 2)), surface, time.Now()),
		"not a nonce": "garbage",
	} {
		fresh := requireUserInfoUseNonce(t, name, s.nonceCall(key, "nonce-bound", map[string]any{"nonce": refused}))
		require.NotEqualf(t, refused, fresh, "%s", name)
	}

	// A nonce of an invalid format makes the proof invalid; the proof
	// checks precede the nonce, so no nonce is sent.
	for name, malformed := range map[string]any{"empty nonce": "", "numeric nonce": 12} {
		r := s.nonceCall(key, "nonce-bound", map[string]any{"nonce": malformed})
		requireChallenge(t, name, r, http.StatusUnauthorized, challengeInvalidProof)
		require.Emptyf(t, r.header.Get(wicket.DPoPNonceHeaderName), "%s", name)
	}
	r = s.userInfo(userInfoRequest{authorization: "DPoP nonce-bound", proofs: []string{
		s.userInfoProof(key, "nonce-bound", proofSpec{htm: http.MethodPost, extra: map[string]any{"nonce": nonce}}),
	}})
	requireChallenge(t, "wrong htm", r, http.StatusUnauthorized, challengeInvalidProof)
	require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))

	// A malformed authorization header is refused before any nonce.
	r = s.userInfo(userInfoRequest{authorization: "DPoP", proofs: []string{s.userInfoProof(key, "nonce-bound", proofSpec{})}})
	requireChallenge(t, "scheme without token", r, http.StatusBadRequest, challengeInvalidRequest)
	require.Empty(t, r.header.Get(wicket.DPoPNonceHeaderName))
}

func TestUserInfoServerNoncesSharedWithTheTokenEndpoint(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true, nonceKeys: nonceKeys(t, nonceKey("k1", 1))})
	key := newProofKey(t)

	// A nonce from the token endpoint obtains a token and serves userinfo.
	tokenNonce := requireUseNonce(t, "token without nonce", s.token(passwordRequest(secretClientId), s.proof(key, proofSpec{})))
	issued := s.token(passwordRequest(secretClientId), s.proof(key, withNonce(tokenNonce)))
	token := requireRealToken(t, "token with nonce", s, issued, key)
	requireUserInfo(t, "userinfo with the token endpoint's nonce", s.nonceCall(key, token, map[string]any{"nonce": tokenNonce}))

	// A nonce from a userinfo challenge serves the token endpoint.
	userInfoNonce := requireUserInfoUseNonce(t, "userinfo without nonce", s.nonceCall(key, token, nil))
	requireRealToken(t, "token with the userinfo nonce", s,
		s.token(passwordRequest(secretClientId), s.proof(key, withNonce(userInfoNonce))), key)
}

func TestUserInfoRefusesResourceServerNonces(t *testing.T) {
	// The authorization server and the resource share one nonce key source;
	// the surfaces alone keep their nonces apart.
	keys := nonceKeys(t, nonceKey("k1", 1))
	s := newScene(t, sceneOptions{enable: true, nonceKeys: keys})
	rs := newResourceServer(s, resourceOptions{nonceKeys: keys})
	key := newProofKey(t)
	s.storeUserInfoReference("nonce-resource", time.Now(), map[string]any{"jkt": key.thumbprint()})

	challenged := rs.get("nonce-resource", rs.proof(key, "nonce-resource", proofSpec{}), false)
	requireResourceChallenge(t, "resource without nonce", challenged, resourceUseNonce)
	resourceNonce := challenged.header.Get(wicket.DPoPNonceHeaderName)
	require.NotEmpty(t, resourceNonce)

	fresh := requireUserInfoUseNonce(t, "resource nonce at userinfo", s.nonceCall(key, "nonce-resource", map[string]any{"nonce": resourceNonce}))
	require.NotEqual(t, resourceNonce, fresh)
	requireUserInfo(t, "server nonce at userinfo", s.nonceCall(key, "nonce-resource", map[string]any{"nonce": fresh}))
}

func TestUserInfoServerNonceKeySourceFailureIsAServerError(t *testing.T) {
	source := &switchingNonceKeys{keys: nonceKeys(t, nonceKey("k1", 1))}
	s := newScene(t, sceneOptions{enable: true, nonceKeys: source})
	key := newProofKey(t)
	s.storeUserInfoReference("nonce-failure", time.Now(), map[string]any{"jkt": key.thumbprint()})

	// A well-formed nonce issued while the keys still work reaches the key
	// read of the check, not only the format checks before it.
	nonce := requireUserInfoUseNonce(t, "setup", s.nonceCall(key, "nonce-failure", nil))
	source.broken.Store(true)
	for name, extra := range map[string]map[string]any{"without nonce": nil, "with nonce": {"nonce": nonce}} {
		r := s.nonceCall(key, "nonce-failure", extra)
		requireFixedServerError(t, name, r)
		require.Emptyf(t, r.header.Get(wicket.DPoPNonceHeaderName), "%s", name)
		require.NotContainsf(t, r.body, subjectId, "%s", name)
	}
	require.Zero(t, s.registry.registers.Load())
}

func TestUserInfoWithoutATokenOffersBothSchemes(t *testing.T) {
	enabled := newScene(t, sceneOptions{enable: true})
	r := enabled.userInfo(userInfoRequest{})
	require.Equal(t, http.StatusUnauthorized, r.status, r.body)
	require.Equal(t, []string{`Bearer realm="wicket", error="invalid_token"`, `DPoP algs="ES256 PS256"`}, r.header.Values("WWW-Authenticate"))
	require.Equal(t, []string{"no-store", "no-cache", "max-age=0"}, r.header.Values("Cache-Control"))
	require.Empty(t, r.body)

	disabled := newScene(t, sceneOptions{})
	r = disabled.userInfo(userInfoRequest{})
	require.Equal(t, http.StatusUnauthorized, r.status, r.body)
	require.Equal(t, []string{`Bearer realm="wicket", error="invalid_token"`}, r.header.Values("WWW-Authenticate"))
}

func TestUserInfoWithoutDPoP(t *testing.T) {
	s := newScene(t, sceneOptions{})
	key := newProofKey(t)
	s.storeUserInfoReference("bound-without-dpop", time.Now(), map[string]any{"jkt": key.thumbprint()})
	s.storeUserInfoReference("unbound-without-dpop", time.Now())

	// Without DPoP the bearer result answers with its own challenge.
	bearerChallenge := []string{`Bearer realm="wicket", error="invalid_token"`}
	r := s.dpopCall(key, "bound-without-dpop")
	require.Equal(t, http.StatusUnauthorized, r.status, r.body)
	require.Equal(t, bearerChallenge, r.header.Values("WWW-Authenticate"))
	r = s.userInfo(userInfoRequest{authorization: "Bearer bound-without-dpop"})
	require.Equal(t, http.StatusUnauthorized, r.status, r.body)
	require.Equal(t, bearerChallenge, r.header.Values("WWW-Authenticate"))
	requireUserInfo(t, "unbound bearer", s.userInfo(userInfoRequest{authorization: "Bearer unbound-without-dpop"}))
	require.Zero(t, s.registry.registers.Load())
}
