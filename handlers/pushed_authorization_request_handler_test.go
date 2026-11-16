// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/replay"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const pushTestSecret = "push-secret"

// pushClientValidator authenticates "push.client" by the secret in the form.
type pushClientValidator struct{ unavailable bool }

func (v pushClientValidator) Validate(r *http.Request) *validators_models.ClientSecretValidationResult {
	result := validators_models.NewClientSecretValidationResult()
	if v.unavailable {
		result.Error = clientassertion.ErrAuthenticationUnavailable
		return result
	}
	if r.PostForm.Get("client_secret") != pushTestSecret {
		result.Error = wicket.TokenErrorsInvalidClient
		return result
	}
	client := storage_models.NewClient()
	client.ClientId = "push.client"
	result.Client = client
	return result
}

// pushRequestValidator records what it validates and answers with err.
type pushRequestValidator struct {
	err    error
	values url.Values
	phase  validators.AuthorizeRequestPhase
}

func (v *pushRequestValidator) Validate(_ context.Context, values url.Values, _ *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	v.values = values
	v.phase = phase
	values.Set("mutated_by_validator", "x")
	return validators_models.NewAuthorizeRequestValidationResultWithErr(validators_models.NewValidatedAuthorizeRequest(), v.err, "")
}

// pushRecorder stores pushes.
type pushRecorder struct {
	err        error
	parameters url.Values
	client     string
}

func (p *pushRecorder) Push(_ context.Context, client *storage_models.Client, parameters url.Values) (string, int, error) {
	if p.err != nil {
		return "", 0, p.err
	}
	p.parameters = parameters
	p.client = client.ClientId
	return "urn:ietf:params:oauth:request_uri:pushed", 60, nil
}

func TestPushedAuthorizationRequestHandler(t *testing.T) {
	t.Parallel()

	form := func(extra string) string {
		return "client_secret=" + pushTestSecret + "&response_type=code&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid" + extra
	}
	tests := map[string]struct {
		method       string
		contentType  string
		body         string
		unavailable  bool
		validatorErr error
		pushErr      error
		wantStatus   int
		wantError    string
		// wantDescription says whether error_description is present.
		wantDescription bool
		wantStored      bool
	}{
		"get":                {method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed},
		"not a form":         {contentType: "application/json", body: "{}", wantStatus: http.StatusUnsupportedMediaType},
		"no authentication":  {body: "response_type=code", wantStatus: http.StatusBadRequest, wantError: "invalid_client"},
		"wrong secret":       {body: "client_secret=wrong", wantStatus: http.StatusBadRequest, wantError: "invalid_client"},
		"store unavailable":  {body: form(""), unavailable: true, wantStatus: http.StatusInternalServerError},
		"other client_id":    {body: form("&client_id=other"), wantStatus: http.StatusBadRequest, wantError: "invalid_request", wantDescription: true},
		"two client_ids":     {body: form("&client_id=push.client&client_id=push.client"), wantStatus: http.StatusBadRequest, wantError: "invalid_request", wantDescription: true},
		"invalid parameters": {body: form(""), validatorErr: wicket.AuthorizeErrorsInvalidRequest, wantStatus: http.StatusBadRequest, wantError: "invalid_request"},
		"invalid scope":      {body: form(""), validatorErr: wicket.AuthorizeErrorsInvalidScope, wantStatus: http.StatusBadRequest, wantError: "invalid_scope"},
		"validator failure":  {body: form(""), validatorErr: wicket.AuthorizeErrorsServerError, wantStatus: http.StatusInternalServerError},
		"store failure":      {body: form(""), pushErr: errors.New("boom"), wantStatus: http.StatusInternalServerError},
		"pushed":             {body: form(""), wantStatus: http.StatusCreated, wantStored: true},
		"pushed with own id": {body: form("&client_id=push.client"), wantStatus: http.StatusCreated, wantStored: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			contentType := tc.contentType
			if contentType == "" {
				contentType = "application/x-www-form-urlencoded"
			}
			// The query string carries an authorization parameter that must
			// not reach the pushed request: only the body counts.
			request := httptest.NewRequest(method, "/connect/pushedauthorization?client_secret="+pushTestSecret+"&prompt=none", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			validator := &pushRequestValidator{err: tc.validatorErr}
			pusher := &pushRecorder{err: tc.pushErr}
			handler := NewPushedAuthorizationRequestHandler(pushClientValidator{unavailable: tc.unavailable}, validator, pusher, nil)

			if err := handler.Process(recorder, request); err != nil {
				t.Fatalf("Process error = %v", err)
			}
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			if tc.wantError != "" {
				var body map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
					t.Fatalf("body %q: %v", recorder.Body.String(), err)
				}
				if body["error"] != tc.wantError {
					t.Fatalf("error = %q, want %q", body["error"], tc.wantError)
				}
				if _, present := body["error_description"]; present != tc.wantDescription && tc.wantError != "invalid_client" {
					t.Fatalf("error_description present = %v, want %v (%s)", present, tc.wantDescription, recorder.Body.String())
				}
			}
			if !tc.wantStored {
				if pusher.parameters != nil {
					t.Fatal("parameters stored although the push failed")
				}
				return
			}
			if validator.phase != validators.AuthorizeRequestPhasePush {
				t.Fatalf("validated in phase %d, want Push", validator.phase)
			}
			if got := recorder.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			if got := recorder.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") || !strings.Contains(got, "no-cache") {
				t.Errorf("Cache-Control = %q", got)
			}
			var body struct {
				RequestUri string `json:"request_uri"`
				ExpiresIn  int    `json:"expires_in"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.RequestUri != "urn:ietf:params:oauth:request_uri:pushed" || body.ExpiresIn != 60 {
				t.Fatalf("body = %+v", body)
			}
			if pusher.client != "push.client" {
				t.Errorf("pushed for %q", pusher.client)
			}
			stored := pusher.parameters
			if stored.Get(wicket.AuthorizeRequestClientId) != "push.client" {
				t.Errorf("stored client_id = %v", stored[wicket.AuthorizeRequestClientId])
			}
			for _, name := range []string{"client_secret", "client_assertion", "client_assertion_type", "mutated_by_validator", wicket.AuthorizeRequestPrompt} {
				if stored.Has(name) {
					t.Errorf("stored parameters carry %s", name)
				}
			}
			if stored.Get(wicket.AuthorizeRequestRedirectUri) != "https://rp/cb" {
				t.Errorf("stored parameters = %v", stored)
			}
		})
	}
}

// TestPushedAuthorizationRequestHandlerNonceSurfaceUnavailable pushes with a
// DPoP header while server nonces are required and the issuer cannot be
// determined: the fixed server error answers before client authentication,
// without a nonce.
func TestPushedAuthorizationRequestHandlerNonceSurfaceUnavailable(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clients := &countingClientValidator{}
	registry := &countingProofRegistry{}
	pusher := &pushRecorder{}
	handler := NewPushedAuthorizationRequestHandler(clients, &pushRequestValidator{}, pusher, nil)
	options := dpop.Options{RequireNonce: true, ProofLifetime: time.Minute, ClockSkew: 10 * time.Second, NonceLifetime: 5 * time.Minute}
	handler.SetDPoP(dpop.NewVerifier(options), registry, options, fixedClock{now: nonceTestNow})
	handler.SetDPoPNonces(dpop.NewNonceSealer(nonceTestKeys(t), options))
	// The surface is the production one; without a request scope the issuer
	// cannot be determined.

	request := httptest.NewRequest(http.MethodPost, "/connect/pushedauthorization",
		strings.NewReader("client_secret="+pushTestSecret+"&response_type=code&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, nonceProof(t, key, ""))
	recorder := httptest.NewRecorder()
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process error = %v", err)
	}
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "Internal Server Error\n" {
		t.Fatalf("status %d body %q", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("headers %v", recorder.Header())
	}
	if recorder.Header().Get(wicket.DPoPNonceHeaderName) != "" {
		t.Fatal("nonce sent")
	}
	if clients.calls.Load() != 0 || registry.calls.Load() != 0 || pusher.parameters != nil {
		t.Fatalf("client authentications %d, registrations %d, stored %v", clients.calls.Load(), registry.calls.Load(), pusher.parameters)
	}
}

// incompleteRequestValidator answers with neither an error nor a validated
// request.
type incompleteRequestValidator struct{}

func (incompleteRequestValidator) Validate(context.Context, url.Values, *claims.ClaimsPrincipal, validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	return validators_models.NewAuthorizeRequestValidationResult(nil)
}

// TestPushedAuthorizationRequestHandlerDPoPWithoutValidatedRequest pushes a
// valid DPoP proof while the validator returns no validated request: the
// fixed server error answers, the proof is not registered and nothing is
// stored.
func TestPushedAuthorizationRequestHandlerDPoPWithoutValidatedRequest(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := &countingProofRegistry{}
	pusher := &pushRecorder{}
	handler := NewPushedAuthorizationRequestHandler(pushClientValidator{}, incompleteRequestValidator{}, pusher, nil)
	options := dpop.Options{ProofLifetime: time.Minute, ClockSkew: 10 * time.Second}
	handler.SetDPoP(dpop.NewVerifier(options), registry, options, fixedClock{now: nonceTestNow})

	// The proof's htu has to name the URL the request is sent to; nonceProof
	// names the token route, and the handler is served on any path, so the
	// request goes there.
	request := httptest.NewRequest(http.MethodPost, "https://wicket.test"+wicket.ProtocolRoutePathsToken,
		strings.NewReader("client_secret="+pushTestSecret+"&response_type=code&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, nonceProof(t, key, ""))
	recorder := httptest.NewRecorder()
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process error = %v", err)
	}
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "Internal Server Error\n" {
		t.Fatalf("status %d body %q", recorder.Code, recorder.Body.String())
	}
	if registry.calls.Load() != 0 || pusher.parameters != nil {
		t.Fatalf("registrations %d, stored %v", registry.calls.Load(), pusher.parameters)
	}
}

// echoingRequestValidator accepts every request and reports the dpop_jkt
// it validated as the effective one, as the validator in production does.
type echoingRequestValidator struct{}

func (echoingRequestValidator) Validate(_ context.Context, values url.Values, _ *claims.ClaimsPrincipal, _ validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	validated := validators_models.NewValidatedAuthorizeRequest()
	validated.DPoPKeyThumbprint = values.Get(wicket.AuthorizeRequestDPoPJkt)
	return validators_models.NewAuthorizeRequestValidationResult(validated)
}

// verdictRegistry counts registrations and answers each with err.
type verdictRegistry struct {
	calls atomic.Int64
	err   error
}

func (r *verdictRegistry) Register(context.Context, string, time.Time) error {
	r.calls.Add(1)
	return r.err
}

func (*verdictRegistry) RemoveExpired(context.Context, time.Time) (int, error) { return 0, nil }

// TestPushedAuthorizationRequestHandlerRefusedDPoPPushIsNotStored pushes a
// valid DPoP proof that is refused after client authentication: a dpop_jkt
// naming another key, a replayed proof, a registry failure. Nothing is
// stored, and a mismatch registers nothing.
func TestPushedAuthorizationRequestHandlerRefusedDPoPPushIsNotStored(t *testing.T) {
	t.Parallel()
	otherKey := strings.Repeat("A", 43)
	cases := []struct {
		name          string
		form          string
		registryErr   error
		status        int
		errorCode     error
		registrations int64
	}{
		{name: "dpop_jkt names another key", form: "&dpop_jkt=" + otherKey, status: http.StatusBadRequest, errorCode: wicket.AuthorizeErrorsInvalidRequest, registrations: 0},
		{name: "replayed proof", registryErr: replay.ErrDuplicateHandle, status: http.StatusBadRequest, errorCode: wicket.TokenErrorsInvalidDPoPProof, registrations: 1},
		{name: "registry failure", registryErr: errors.New("store down"), status: http.StatusInternalServerError, registrations: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			registry := &verdictRegistry{err: tc.registryErr}
			pusher := &pushRecorder{}
			handler := NewPushedAuthorizationRequestHandler(pushClientValidator{}, echoingRequestValidator{}, pusher, nil)
			options := dpop.Options{ProofLifetime: time.Minute, ClockSkew: 10 * time.Second}
			handler.SetDPoP(dpop.NewVerifier(options), registry, options, fixedClock{now: nonceTestNow})

			request := httptest.NewRequest(http.MethodPost, "https://wicket.test"+wicket.ProtocolRoutePathsToken,
				strings.NewReader("client_secret="+pushTestSecret+"&response_type=code&redirect_uri=https%3A%2F%2Frp%2Fcb&scope=openid"+tc.form))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set(wicket.DPoPHeaderName, nonceProof(t, key, ""))
			recorder := httptest.NewRecorder()
			if err := handler.Process(recorder, request); err != nil {
				t.Fatalf("Process error = %v", err)
			}
			if recorder.Code != tc.status {
				t.Fatalf("status %d body %q", recorder.Code, recorder.Body.String())
			}
			if tc.errorCode != nil {
				var body struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || body.Error != tc.errorCode.Error() {
					t.Fatalf("body %q, want error %q", recorder.Body.String(), tc.errorCode.Error())
				}
			}
			if registry.calls.Load() != tc.registrations {
				t.Fatalf("registrations %d, want %d", registry.calls.Load(), tc.registrations)
			}
			if pusher.parameters != nil {
				t.Fatalf("stored %v", pusher.parameters)
			}
		})
	}
}
