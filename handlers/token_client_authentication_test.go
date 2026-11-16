// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func clientFailure(err error) *validators_models.ClientSecretValidationResult {
	result := validators_models.NewClientSecretValidationResult()
	result.Error = err
	return result
}

func tokenFormWithAuthorization(value string) func() *http.Request {
	return func() *http.Request {
		request := newTokenForm()
		if value != "" {
			request.Header.Set("Authorization", value)
		}
		return request
	}
}

// TestTokenHandlerClientAuthenticationFailure covers the RFC 6749 §5.2 rule:
// an invalid_client from client authentication on a request carrying an
// Authorization header is 401 with a challenge; everything else keeps 400.
func TestTokenHandlerClientAuthenticationFailure(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		request       func() *http.Request
		clientResult  *validators_models.ClientSecretValidationResult
		requestResult *validators_models.TokenRequestValidationResult
		generatorErr  error
		wantStatus    int
		wantError     string
		wantChallenge string
	}{
		"invalid_client through Basic is 401 with the Basic challenge": {
			request:       tokenFormWithAuthorization("Basic Y2xpZW50Ondyb25n"),
			clientResult:  clientFailure(wicket.TokenErrorsInvalidClient),
			wantStatus:    http.StatusUnauthorized,
			wantError:     "invalid_client",
			wantChallenge: `Basic realm="wicket"`,
		},
		"invalid_client with another scheme echoes the scheme": {
			request:       tokenFormWithAuthorization("Foo x"),
			clientResult:  clientFailure(wicket.TokenErrorsInvalidClient),
			wantStatus:    http.StatusUnauthorized,
			wantError:     "invalid_client",
			wantChallenge: "Foo",
		},
		"nil client result with an Authorization header is 401": {
			request:       tokenFormWithAuthorization("Basic Y2xpZW50Ondyb25n"),
			clientResult:  nil,
			wantStatus:    http.StatusUnauthorized,
			wantError:     "invalid_client",
			wantChallenge: `Basic realm="wicket"`,
		},
		"wrapped invalid_client through Basic is 401": {
			request:       tokenFormWithAuthorization("Basic Y2xpZW50Ondyb25n"),
			clientResult:  clientFailure(fmt.Errorf("authenticator: %w", wicket.TokenErrorsInvalidClient)),
			wantStatus:    http.StatusUnauthorized,
			wantError:     "invalid_client",
			wantChallenge: `Basic realm="wicket"`,
		},
		"invalid_client with credentials in the form stays 400": {
			request:      tokenFormWithAuthorization(""),
			clientResult: clientFailure(wicket.TokenErrorsInvalidClient),
			wantStatus:   http.StatusBadRequest,
			wantError:    "invalid_client",
		},
		"invalid_request from a malformed Basic header stays 400": {
			request:      tokenFormWithAuthorization("Basic !!!"),
			clientResult: clientFailure(wicket.TokenErrorsInvalidRequest),
			wantStatus:   http.StatusBadRequest,
			wantError:    "invalid_request",
		},
		"invalid_client after successful authentication stays 400": {
			request:      tokenFormWithAuthorization("Basic Y2xpZW50OnNlY3JldA=="),
			clientResult: successClientResult(),
			requestResult: validators_models.NewTokenRequestValidationResult(
				validators_models.NewValidatedTokenRequest(),
				validators_models.WithTokenRequestValidationResultError(wicket.TokenErrorsInvalidClient),
			),
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_client",
		},
		"invalid_client from token issuance stays 400": {
			request:       tokenFormWithAuthorization("Basic Y2xpZW50OnNlY3JldA=="),
			clientResult:  successClientResult(),
			requestResult: validators_models.NewTokenRequestValidationResult(validators_models.NewValidatedTokenRequest()),
			generatorErr:  fmt.Errorf("issue: %w", wicket.TokenErrorsInvalidClient),
			wantStatus:    http.StatusBadRequest,
			wantError:     "invalid_client",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			handler := NewTokenHandler(
				&fakeClientSecretValidator{result: tt.clientResult},
				&fakeTokenRequestValidator{result: tt.requestResult},
				&fakeTokenResponseGenerator{err: tt.generatorErr},
				nil,
			)
			recorder := httptest.NewRecorder()
			if err := handler.Process(recorder, tt.request()); err != nil {
				t.Fatalf("process: %v", err)
			}
			response := recorder.Result()
			if response.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", response.StatusCode, tt.wantStatus, recorder.Body.String())
			}
			if got := response.Header.Get("WWW-Authenticate"); got != tt.wantChallenge {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tt.wantChallenge)
			}
			if got := response.Header.Get("Content-Type"); got != "application/json" {
				t.Fatalf("Content-Type = %q", got)
			}
			if got := response.Header.Values("Cache-Control"); len(got) != 3 || got[0] != "no-store" || got[1] != "no-cache" || got[2] != "max-age=0" {
				t.Fatalf("Cache-Control = %q", got)
			}
			if got := response.Header.Get("Pragma"); got != "no-cache" {
				t.Fatalf("Pragma = %q", got)
			}
			var body map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body %q: %v", recorder.Body.String(), err)
			}
			if body["error"] != tt.wantError {
				t.Fatalf("error = %v, want %v", body["error"], tt.wantError)
			}
			if tt.wantStatus == http.StatusUnauthorized {
				if _, ok := body["error_description"]; ok || len(body) != 1 {
					t.Fatalf("body %v", body)
				}
			}
		})
	}
}

func TestTokenHandlerAuthenticationUnavailableIgnoresAuthorizationHeader(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"", "Basic Y2xpZW50Ondyb25n"} {
		handler := NewTokenHandler(
			&fakeClientSecretValidator{result: clientFailure(clientassertion.ErrAuthenticationUnavailable)},
			&fakeTokenRequestValidator{},
			&fakeTokenResponseGenerator{},
			nil,
		)
		recorder := httptest.NewRecorder()
		if err := handler.Process(recorder, tokenFormWithAuthorization(authorization)()); err != nil {
			t.Fatalf("process: %v", err)
		}
		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("authorization %q: status %d", authorization, recorder.Code)
		}
		if got := recorder.Result().Header.Get("WWW-Authenticate"); got != "" {
			t.Fatalf("authorization %q: WWW-Authenticate %q", authorization, got)
		}
	}
}

// failingClientValidator answers every authentication with invalid_client.
type failingClientValidator struct{}

func (failingClientValidator) Validate(*http.Request) *validators_models.ClientSecretValidationResult {
	return clientFailure(wicket.TokenErrorsInvalidClient)
}

func TestTokenHandlerUnauthorizedClientKeepsTheFreshDPoPNonce(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := newNonceHandler(t, nonceTestKeys(t))
	h.handler.clientValidator = failingClientValidator{}

	challenge := h.post(t, nonceProof(t, key, ""))
	nonce := challenge.Header().Get(wicket.DPoPNonceHeaderName)
	if challenge.Code != http.StatusBadRequest || nonce == "" {
		t.Fatalf("challenge: status %d body %s", challenge.Code, challenge.Body.String())
	}

	request := newTokenForm()
	request.Header.Add(wicket.DPoPHeaderName, nonceProof(t, key, nonce))
	request.Header.Set("Authorization", "Basic Y2xpZW50Ondyb25n")
	recorder := httptest.NewRecorder()
	if err := h.handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	response := recorder.Result()
	if response.StatusCode != http.StatusUnauthorized || tokenError(t, recorder) != "invalid_client" {
		t.Fatalf("status %d body %s", response.StatusCode, recorder.Body.String())
	}
	if got := response.Header.Get("WWW-Authenticate"); got != `Basic realm="wicket"` {
		t.Fatalf("WWW-Authenticate %q", got)
	}
	if response.Header.Get(wicket.DPoPNonceHeaderName) == "" {
		t.Fatal("401 carries no DPoP nonce")
	}
}
