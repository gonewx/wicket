// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/replay"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const userInfoTestEndpoint = "https://wicket.test/connect/userinfo"

// userInfoProofKey signs userinfo proofs in these tests.
type userInfoProofKey struct{ private *ecdsa.PrivateKey }

func newUserInfoProofKey(t *testing.T) userInfoProofKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return userInfoProofKey{private: key}
}

func (k userInfoProofKey) members() (string, string) {
	x, y := make([]byte, 32), make([]byte, 32)
	k.private.X.FillBytes(x)
	k.private.Y.FillBytes(y)
	return base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y)
}

// thumbprint is computed here from the canonical JSON (RFC 7638).
func (k userInfoProofKey) thumbprint() string {
	x, y := k.members()
	digest := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// proof signs a GET proof for the userinfo endpoint carrying the ath of
// token.
func (k userInfoProofKey) proof(t *testing.T, token string, jti string, now time.Time) string {
	t.Helper()
	return k.proofWithNonce(t, token, jti, now, "")
}

// proofWithNonce signs the proof of proof carrying nonce, unless it is
// empty.
func (k userInfoProofKey) proofWithNonce(t *testing.T, token string, jti string, now time.Time, nonce string) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	x, y := k.members()
	header, _ := json.Marshal(map[string]any{
		"typ": "dpop+jwt", "alg": "ES256",
		"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y},
	})
	tokenDigest := sha256.Sum256([]byte(token))
	proofClaims := map[string]any{
		"jti": jti, "htm": http.MethodGet, "htu": userInfoTestEndpoint, "iat": now.Unix(),
		"ath": encode(tokenDigest[:]),
	}
	if nonce != "" {
		proofClaims["nonce"] = nonce
	}
	claims, _ := json.Marshal(proofClaims)
	input := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + encode(signature)
}

func newDPoPUserInfoHandler(t *testing.T, cnf any, registry replay.Registry, now time.Time, logger *slog.Logger) *UserInfoHandler {
	t.Helper()
	handler := newUserInfoHandlerUnderTest(userInfoResultWith(cnf), map[string]any{"sub": "subject-1"})
	if logger != nil {
		handler.logger = logger
	}
	options := dpop.Options{SigningAlgorithms: []string{"ES256"}}
	handler.SetDPoP(dpop.NewVerifier(options), registry, options, fixedClock{now: now})
	return handler
}

func TestUserInfoDPoPAcceptsABoundToken(t *testing.T) {
	t.Parallel()
	const token = "bound-token"
	now := time.Unix(1_800_000_000, 0)
	key := newUserInfoProofKey(t)
	handler := newDPoPUserInfoHandler(t, map[string]any{"jkt": key.thumbprint()}, replay.NewMemoryRegistry(), now, nil)

	proof := key.proof(t, token, "jti-1", now)
	for attempt, wantStatus := range []int{http.StatusOK, http.StatusUnauthorized} {
		request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
		request.Header.Set("Authorization", "DPoP "+token)
		request.Header.Set(wicket.DPoPHeaderName, proof)
		recorder := httptest.NewRecorder()
		if err := handler.Process(recorder, request); err != nil {
			t.Fatalf("Process: %v", err)
		}
		if recorder.Code != wantStatus {
			t.Fatalf("attempt %d: status = %d, want %d", attempt, recorder.Code, wantStatus)
		}
		if wantStatus != http.StatusOK {
			if got := recorder.Header().Get("WWW-Authenticate"); got != `DPoP error="invalid_dpop_proof", algs="ES256"` {
				t.Fatalf("replay challenge = %q", got)
			}
		}
	}
}

func TestUserInfoDPoPRejectsMalformedRequests(t *testing.T) {
	t.Parallel()
	const token = "bound-token"
	now := time.Unix(1_800_000_000, 0)
	key := newUserInfoProofKey(t)
	cases := map[string]struct {
		method        string
		authorization string
		form          string
	}{
		"scheme without a token":  {method: http.MethodGet, authorization: "DPoP"},
		"token with whitespace":   {method: http.MethodGet, authorization: "DPoP bound token"},
		"token also in the form":  {method: http.MethodPost, authorization: "DPoP " + token, form: "access_token=" + token},
		"empty token in the form": {method: http.MethodPost, authorization: "DPoP " + token, form: "access_token="},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			registry := &recordingRegistry{}
			handler := newDPoPUserInfoHandler(t, map[string]any{"jkt": key.thumbprint()}, registry, now, nil)
			var body *strings.Reader
			if tc.form != "" {
				body = strings.NewReader(tc.form)
			} else {
				body = strings.NewReader("")
			}
			request := httptest.NewRequest(tc.method, userInfoTestEndpoint, body)
			if tc.form != "" {
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			request.Header.Set("Authorization", tc.authorization)
			request.Header.Set(wicket.DPoPHeaderName, key.proof(t, token, "jti-"+name, now))
			recorder := httptest.NewRecorder()
			if err := handler.Process(recorder, request); err != nil {
				t.Fatalf("Process: %v", err)
			}
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", recorder.Code)
			}
			if got := recorder.Header().Get("WWW-Authenticate"); got != `DPoP error="invalid_request", algs="ES256"` {
				t.Fatalf("challenge = %q", got)
			}
			if registry.calls != 0 {
				t.Fatalf("registry called %d times", registry.calls)
			}
		})
	}
}

// recordingRegistry counts registrations and accepts them all.
type recordingRegistry struct{ calls int }

func (r *recordingRegistry) Register(context.Context, string, time.Time) error {
	r.calls++
	return nil
}

func (*recordingRegistry) RemoveExpired(context.Context, time.Time) (int, error) { return 0, nil }

func TestUserInfoDPoPLogsRegistryFailureByTypeOnly(t *testing.T) {
	t.Parallel()
	const marker = "registry-secret-marker"
	const jti = "proof-jti-marker"
	const token = "bound-token"
	now := time.Unix(1_800_000_000, 0)
	key := newUserInfoProofKey(t)

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	handler := newDPoPUserInfoHandler(t, map[string]any{"jkt": key.thumbprint()}, markerRegistry{marker: marker}, now, logger)

	request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set(wicket.DPoPHeaderName, key.proof(t, token, jti, now))
	recorder := httptest.NewRecorder()
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}

	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "Internal Server Error\n" {
		t.Fatalf("status %d body %q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "subject-1") || recorder.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("failure leaks claims or a challenge: %v %q", recorder.Header(), recorder.Body.String())
	}
	output := logs.String()
	if !strings.Contains(output, "DPoP proof could not be registered") || !strings.Contains(output, "error_type=") {
		t.Fatalf("registry failure not logged by type: %q", output)
	}
	for _, secret := range []string{marker, "key=", jti, token} {
		if strings.Contains(output, secret) {
			t.Fatalf("log output carries %q: %q", secret, output)
		}
	}
}

func TestUserInfoBearerRefusesBoundTokens(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	cases := map[string]struct {
		cnf        any
		wantOk     bool
		wantHeader string
	}{
		"unbound token":           {cnf: map[string]any{"other": "x"}, wantOk: true},
		"bound token":             {cnf: map[string]any{"jkt": "abc"}, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"bound token as JSON":     {cnf: `{"jkt":"abc"}`, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"numeric jkt":             {cnf: map[string]any{"jkt": 12.0}, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"broken JSON":             {cnf: `{"jkt":`, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"null confirmation":       {cnf: nil, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"empty jkt":               {cnf: map[string]any{"jkt": ""}, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
		"bound token with a cert": {cnf: map[string]any{"jkt": "abc", "x5t#S256": "def"}, wantHeader: `DPoP error="invalid_token", algs="ES256"`},
	}
	for name, tc := range cases {
		for _, enabled := range []bool{true, false} {
			t.Run(name+map[bool]string{true: " with DPoP", false: " without DPoP"}[enabled], func(t *testing.T) {
				t.Parallel()
				handler := newUserInfoHandlerUnderTest(userInfoResultWith(tc.cnf), map[string]any{"sub": "subject-1"})
				if enabled {
					options := dpop.Options{SigningAlgorithms: []string{"ES256"}}
					handler.SetDPoP(dpop.NewVerifier(options), replay.NewMemoryRegistry(), options, fixedClock{now: now})
				}
				request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
				request.Header.Set("Authorization", "Bearer some-token")
				recorder := httptest.NewRecorder()
				if err := handler.Process(recorder, request); err != nil {
					t.Fatalf("Process: %v", err)
				}
				if tc.wantOk {
					if recorder.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200", recorder.Code)
					}
					return
				}
				if recorder.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", recorder.Code)
				}
				if enabled {
					if got := recorder.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != tc.wantHeader {
						t.Fatalf("challenge = %q, want %q", got, tc.wantHeader)
					}
					return
				}
				// Without DPoP the existing bearer result answers.
				if got := recorder.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != `Bearer realm="wicket", error="invalid_token"` {
					t.Fatalf("challenge = %q, want a single bearer invalid_token", got)
				}
			})
		}
	}
}

func TestUserInfoWithoutDPoPKeepsTheDPoPSchemeUnrecognized(t *testing.T) {
	t.Parallel()
	key := newUserInfoProofKey(t)
	handler := newUserInfoHandlerUnderTest(userInfoResultWith(map[string]any{"jkt": key.thumbprint()}), map[string]any{"sub": "subject-1"})
	request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
	request.Header.Set("Authorization", "DPoP bound-token")
	request.Header.Set(wicket.DPoPHeaderName, key.proof(t, "bound-token", "jti-1", time.Unix(1_800_000_000, 0)))
	recorder := httptest.NewRecorder()
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if got := recorder.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != `Bearer realm="wicket", error="invalid_token"` {
		t.Fatalf("challenge = %q, want a single bearer invalid_token", got)
	}
}

// countingNonceSource counts the reads of the keys it hands out.
type countingNonceSource struct {
	keys  dpop.NonceKeySource
	reads atomic.Int64
}

func (s *countingNonceSource) NonceKeys() (dpop.NonceKey, []dpop.NonceKey, error) {
	s.reads.Add(1)
	return s.keys.NonceKeys()
}

// userInfoNonceOptions are the options of the userinfo handlers demanding
// server nonces in these tests.
var userInfoNonceOptions = dpop.Options{
	SigningAlgorithms: []string{"ES256"}, RequireNonce: true,
	ProofLifetime: time.Minute, ClockSkew: 10 * time.Second, NonceLifetime: 5 * time.Minute,
}

type nonceUserInfo struct {
	handler  *UserInfoHandler
	key      userInfoProofKey
	registry *countingProofRegistry
	logs     *bytes.Buffer
}

// newNonceUserInfoHandler builds a userinfo handler demanding server nonces
// issued by source on nonceTestSurface, serving a token bound to its key.
func newNonceUserInfoHandler(t *testing.T, source dpop.NonceKeySource) nonceUserInfo {
	t.Helper()
	u := nonceUserInfo{key: newUserInfoProofKey(t), registry: &countingProofRegistry{}, logs: &bytes.Buffer{}}
	u.handler = newUserInfoHandlerUnderTest(userInfoResultWith(map[string]any{"jkt": u.key.thumbprint()}), map[string]any{"sub": "subject-1"})
	u.handler.logger = slog.New(slog.NewTextHandler(u.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	u.handler.SetDPoP(dpop.NewVerifier(userInfoNonceOptions), u.registry, userInfoNonceOptions, fixedClock{now: nonceTestNow})
	u.handler.SetDPoPNonces(dpop.NewNonceSealer(source, userInfoNonceOptions))
	u.handler.dpop.surface = func(*http.Request) (string, bool) { return nonceTestSurface, true }
	return u
}

// get presents token with the DPoP scheme and the given proofs.
func (u nonceUserInfo) get(t *testing.T, authorization string, proofs ...string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
	request.Header.Set("Authorization", authorization)
	for _, proof := range proofs {
		request.Header.Add(wicket.DPoPHeaderName, proof)
	}
	recorder := httptest.NewRecorder()
	if err := u.handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	return recorder
}

func (u nonceUserInfo) call(t *testing.T, nonce string) *httptest.ResponseRecorder {
	t.Helper()
	const token = "bound-token"
	return u.get(t, "DPoP "+token, u.key.proofWithNonce(t, token, "jti-"+strconv.FormatInt(nonceProofSequence.Add(1), 10), nonceTestNow, nonce))
}

func TestUserInfoDPoPNonceAccepted(t *testing.T) {
	t.Parallel()
	u := newNonceUserInfoHandler(t, nonceTestKeys(t))
	sealer := dpop.NewNonceSealer(nonceTestKeys(t), userInfoNonceOptions)
	nonce, err := sealer.Issue(nonceTestSurface, nonceTestNow.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	deadline, err := sealer.Check(nonce, nonceTestSurface, nonceTestNow)
	if err != nil {
		t.Fatal(err)
	}

	r := u.call(t, nonce)
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "subject-1") {
		t.Fatalf("status %d body %q", r.Code, r.Body.String())
	}
	if got := r.Header().Get(wicket.DPoPNonceHeaderName); got != "" {
		t.Fatalf("DPoP-Nonce %q on a success", got)
	}
	if u.registry.calls.Load() != 1 {
		t.Fatalf("registrations %d", u.registry.calls.Load())
	}
	// The nonce deadline outlasts iat + ProofLifetime, so it sets the expiry.
	want := deadline.Add(userInfoNonceOptions.ClockSkew)
	if !deadline.After(nonceTestNow.Add(userInfoNonceOptions.ProofLifetime)) || !u.registry.expiresAt.Equal(want) {
		t.Fatalf("registration expires at %v, want %v", u.registry.expiresAt, want)
	}
}

func TestUserInfoDPoPNonceChallenges(t *testing.T) {
	t.Parallel()
	keys := nonceTestKeys(t)
	sealer := dpop.NewNonceSealer(keys, userInfoNonceOptions)
	issue := func(source dpop.NonceKeySource, surface string, at time.Time) string {
		nonce, err := dpop.NewNonceSealer(source, userInfoNonceOptions).Issue(surface, at)
		if err != nil {
			t.Fatal(err)
		}
		return nonce
	}
	otherKeys, err := dpop.NewStaticNonceKeys(dpop.NonceKey{Id: "k1", Secret: bytes.Repeat([]byte{4}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing":          "",
		"expired":          issue(keys, nonceTestSurface, nonceTestNow.Add(-10*time.Minute)),
		"forged":           issue(otherKeys, nonceTestSurface, nonceTestNow),
		"resource surface": issue(keys, "resource-server https://api.example", nonceTestNow),
		"not a nonce":      "garbage",
	}
	for name, nonce := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newNonceUserInfoHandler(t, keys)
			r := u.call(t, nonce)
			if r.Code != http.StatusUnauthorized {
				t.Fatalf("status %d", r.Code)
			}
			want := `DPoP error="use_dpop_nonce", error_description="DPoP proof must carry the server nonce", algs="ES256"`
			if got := r.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != want {
				t.Fatalf("challenge %q", got)
			}
			if r.Header().Get("Cache-Control") != "no-store" || r.Body.Len() != 0 {
				t.Fatalf("Cache-Control %q body %q", r.Header().Get("Cache-Control"), r.Body.String())
			}
			fresh := r.Header().Get(wicket.DPoPNonceHeaderName)
			if fresh == "" || fresh == nonce {
				t.Fatalf("DPoP-Nonce %q", fresh)
			}
			if _, err := sealer.Check(fresh, nonceTestSurface, nonceTestNow); err != nil {
				t.Fatalf("fresh nonce refused: %v", err)
			}
			if u.registry.calls.Load() != 0 {
				t.Fatal("a challenged proof was registered")
			}
			// The fresh nonce is accepted.
			if retry := u.call(t, fresh); retry.Code != http.StatusOK {
				t.Fatalf("retry status %d", retry.Code)
			}
		})
	}
}

func TestUserInfoDPoPNonceFollowsTheProofChecks(t *testing.T) {
	t.Parallel()
	const token = "bound-token"
	cases := map[string]struct {
		authorization string
		proof         func(t *testing.T, u nonceUserInfo) string
		wantStatus    int
		wantChallenge string
	}{
		"malformed authorization": {
			authorization: "DPoP",
			proof: func(t *testing.T, u nonceUserInfo) string {
				return u.key.proof(t, token, "jti-malformed", nonceTestNow)
			},
			wantStatus: http.StatusBadRequest, wantChallenge: `DPoP error="invalid_request", algs="ES256"`,
		},
		"invalid proof": {
			authorization: "DPoP " + token,
			proof:         func(*testing.T, nonceUserInfo) string { return "not.a.proof" },
			wantStatus:    http.StatusUnauthorized, wantChallenge: `DPoP error="invalid_dpop_proof", algs="ES256"`,
		},
		"ath of another token": {
			authorization: "DPoP " + token,
			proof: func(t *testing.T, u nonceUserInfo) string {
				return u.key.proof(t, "other-token", "jti-ath", nonceTestNow)
			},
			wantStatus: http.StatusUnauthorized, wantChallenge: `DPoP error="invalid_dpop_proof", algs="ES256"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			source := &countingNonceSource{keys: nonceTestKeys(t)}
			u := newNonceUserInfoHandler(t, source)
			r := u.get(t, tc.authorization, tc.proof(t, u))
			if r.Code != tc.wantStatus {
				t.Fatalf("status %d", r.Code)
			}
			if got := r.Header().Values("WWW-Authenticate"); len(got) != 1 || got[0] != tc.wantChallenge {
				t.Fatalf("challenge %q", got)
			}
			if r.Header().Get(wicket.DPoPNonceHeaderName) != "" {
				t.Fatal("DPoP-Nonce sent")
			}
			if source.reads.Load() != 0 || u.registry.calls.Load() != 0 {
				t.Fatalf("nonce key reads %d, registrations %d", source.reads.Load(), u.registry.calls.Load())
			}
		})
	}
}

func TestUserInfoDPoPNonceNotSentOnOtherRefusals(t *testing.T) {
	t.Parallel()
	keys := nonceTestKeys(t)
	u := newNonceUserInfoHandler(t, keys)
	// The token is bound to another key; the nonce is accepted first.
	u.handler.requestValidator = &fakeUserInfoRequestValidator{result: userInfoResultWith(map[string]any{"jkt": newUserInfoProofKey(t).thumbprint()})}
	nonce, err := dpop.NewNonceSealer(keys, userInfoNonceOptions).Issue(nonceTestSurface, nonceTestNow)
	if err != nil {
		t.Fatal(err)
	}
	r := u.call(t, nonce)
	if r.Code != http.StatusUnauthorized || r.Header().Get("WWW-Authenticate") != `DPoP error="invalid_token", algs="ES256"` {
		t.Fatalf("status %d challenge %q", r.Code, r.Header().Get("WWW-Authenticate"))
	}
	if r.Header().Get(wicket.DPoPNonceHeaderName) != "" || u.registry.calls.Load() != 0 {
		t.Fatal("DPoP-Nonce sent or proof registered")
	}
}

func TestUserInfoDPoPNonceUnavailableIsAServerError(t *testing.T) {
	t.Parallel()
	const marker = "nonce-source-secret-marker"
	wellFormed, err := dpop.NewNonceSealer(nonceTestKeys(t), userInfoNonceOptions).Issue(nonceTestSurface, nonceTestNow)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		source  dpop.NonceKeySource
		nonce   string
		surface func(*http.Request) (string, bool)
	}{
		"key source fails issuing":  {source: failingNonceSource{marker: marker}},
		"key source fails checking": {source: failingNonceSource{marker: marker}, nonce: wellFormed},
		"issuer unavailable":        {source: nonceTestKeys(t), surface: authorizationServerNonceSurface},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newNonceUserInfoHandler(t, tc.source)
			if tc.surface != nil {
				// Without a request scope the issuer cannot be determined.
				u.handler.dpop.surface = tc.surface
			}
			r := u.call(t, tc.nonce)
			if r.Code != http.StatusInternalServerError || r.Body.String() != "Internal Server Error\n" {
				t.Fatalf("status %d body %q", r.Code, r.Body.String())
			}
			if r.Header().Get(wicket.DPoPNonceHeaderName) != "" || r.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("headers %v", r.Header())
			}
			if u.registry.calls.Load() != 0 {
				t.Fatal("proof registered")
			}
			if !strings.Contains(u.logs.String(), "error_type=") || strings.Contains(u.logs.String(), marker) {
				t.Fatalf("log output %q", u.logs.String())
			}
		})
	}
}

func TestUserInfoWithoutNoncesIgnoresTheNonceClaim(t *testing.T) {
	t.Parallel()
	const token = "bound-token"
	key := newUserInfoProofKey(t)
	handler := newDPoPUserInfoHandler(t, map[string]any{"jkt": key.thumbprint()}, replay.NewMemoryRegistry(), nonceTestNow, nil)
	request := httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set(wicket.DPoPHeaderName, key.proofWithNonce(t, token, "jti-1", nonceTestNow, "not-a-server-nonce"))
	recorder := httptest.NewRecorder()
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if recorder.Code != http.StatusOK || recorder.Header().Get(wicket.DPoPNonceHeaderName) != "" {
		t.Fatalf("status %d nonce %q", recorder.Code, recorder.Header().Get(wicket.DPoPNonceHeaderName))
	}
}

func TestSetDPoPNoncesGuards(t *testing.T) {
	t.Parallel()
	sealer := dpop.NewNonceSealer(nil, dpop.Options{})
	withoutNonces := dpop.Options{}
	cases := map[string]struct {
		call     func()
		wantText string
	}{
		"userinfo without SetDPoP": {
			call:     func() { newUserInfoHandlerUnderTest(nil, nil).SetDPoPNonces(sealer) },
			wantText: "SetDPoP",
		},
		"userinfo without RequireNonce": {
			call: func() {
				h := newUserInfoHandlerUnderTest(nil, nil)
				h.SetDPoP(dpop.NewVerifier(withoutNonces), nil, withoutNonces, fixedClock{now: nonceTestNow})
				h.SetDPoPNonces(sealer)
			},
			wantText: "RequireNonce",
		},
		"token without RequireNonce": {
			call: func() {
				h := NewTokenHandler(nil, nil, nil, nil)
				h.SetDPoP(dpop.NewVerifier(withoutNonces), nil, withoutNonces, fixedClock{now: nonceTestNow})
				h.SetDPoPNonces(sealer)
			},
			wantText: "RequireNonce",
		},
		"PAR without SetDPoP": {
			call:     func() { NewPushedAuthorizationRequestHandler(nil, nil, nil, nil).SetDPoPNonces(sealer) },
			wantText: "SetDPoP",
		},
		"PAR without RequireNonce": {
			call: func() {
				h := NewPushedAuthorizationRequestHandler(nil, nil, nil, nil)
				h.SetDPoP(dpop.NewVerifier(withoutNonces), nil, withoutNonces, fixedClock{now: nonceTestNow})
				h.SetDPoPNonces(sealer)
			},
			wantText: "RequireNonce",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				recovered := recover()
				text, _ := recovered.(string)
				if recovered == nil || !strings.Contains(text, tc.wantText) {
					t.Fatalf("panic %v, want text with %q", recovered, tc.wantText)
				}
			}()
			tc.call()
		})
	}
}

func TestUserInfoWithoutATokenChallenges(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		enable bool
		want   []string
	}{
		"DPoP enabled":     {enable: true, want: []string{`Bearer realm="wicket", error="invalid_token"`, `DPoP algs="ES256 PS256"`}},
		"DPoP not enabled": {want: []string{`Bearer realm="wicket", error="invalid_token"`}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler := newUserInfoHandlerUnderTest(userInfoResultWith(), map[string]any{"sub": "subject-1"})
			if tc.enable {
				options := dpop.Options{SigningAlgorithms: []string{"ES256", "PS256"}}
				handler.SetDPoP(dpop.NewVerifier(options), replay.NewMemoryRegistry(), options, fixedClock{now: nonceTestNow})
			}
			recorder := httptest.NewRecorder()
			if err := handler.Process(recorder, httptest.NewRequest(http.MethodGet, userInfoTestEndpoint, nil)); err != nil {
				t.Fatalf("Process: %v", err)
			}
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status %d", recorder.Code)
			}
			if got := recorder.Header().Values("WWW-Authenticate"); !slices.Equal(got, tc.want) {
				t.Fatalf("challenge %q, want %q", got, tc.want)
			}
			if got := recorder.Header().Values("Cache-Control"); !slices.Equal(got, []string{"no-store", "no-cache", "max-age=0"}) {
				t.Fatalf("Cache-Control %q", got)
			}
		})
	}
}

func TestUserInfoBearerPathIgnoresServerNonces(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		bound         bool
		wantStatus    int
		wantChallenge string
	}{
		"bound token as bearer":            {bound: true, wantStatus: http.StatusUnauthorized, wantChallenge: `DPoP error="invalid_token", algs="ES256"`},
		"unbound bearer with a DPoP proof": {wantStatus: http.StatusOK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			source := &countingNonceSource{keys: nonceTestKeys(t)}
			u := newNonceUserInfoHandler(t, source)
			if !tc.bound {
				u.handler.requestValidator = &fakeUserInfoRequestValidator{result: userInfoResultWith()}
			}
			r := u.get(t, "Bearer some-token", u.key.proof(t, "some-token", "jti-bearer", nonceTestNow))
			if r.Code != tc.wantStatus {
				t.Fatalf("status %d", r.Code)
			}
			if got := r.Header().Get("WWW-Authenticate"); got != tc.wantChallenge {
				t.Fatalf("challenge %q", got)
			}
			if r.Header().Get(wicket.DPoPNonceHeaderName) != "" || source.reads.Load() != 0 || u.registry.calls.Load() != 0 {
				t.Fatalf("nonce %q, key reads %d, registrations %d",
					r.Header().Get(wicket.DPoPNonceHeaderName), source.reads.Load(), u.registry.calls.Load())
			}
		})
	}
}

func TestUserInfoDPoPNonceChallengePrecedesTokenValidation(t *testing.T) {
	t.Parallel()
	cases := map[string]*validators_models.UserInfoRequestValidationResult{
		"invalid token":        {ValidationResult: &validators_models.ValidationResult{Error: wicket.ProtectedResourceErrorsInvalidToken}},
		"unbound token":        userInfoResultWith(),
		"token of another key": userInfoResultWith(map[string]any{"jkt": "other-thumbprint"}),
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newNonceUserInfoHandler(t, nonceTestKeys(t))
			u.handler.requestValidator = &fakeUserInfoRequestValidator{result: result}
			r := u.call(t, "")
			want := `DPoP error="use_dpop_nonce", error_description="DPoP proof must carry the server nonce", algs="ES256"`
			if r.Code != http.StatusUnauthorized || r.Header().Get("WWW-Authenticate") != want {
				t.Fatalf("status %d challenge %q", r.Code, r.Header().Get("WWW-Authenticate"))
			}
			if r.Header().Get(wicket.DPoPNonceHeaderName) == "" || u.registry.calls.Load() != 0 {
				t.Fatalf("nonce %q, registrations %d", r.Header().Get(wicket.DPoPNonceHeaderName), u.registry.calls.Load())
			}
		})
	}
}
