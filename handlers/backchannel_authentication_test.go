// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type cibaHandlerClientValidator struct {
	result *validators_models.ClientSecretValidationResult
}

func (v cibaHandlerClientValidator) Validate(*http.Request) *validators_models.ClientSecretValidationResult {
	return v.result
}

type cibaHandlerRequestValidator struct {
	result *validators_models.BackchannelAuthenticationRequestValidationResult
}

func (v cibaHandlerRequestValidator) Validate(ctx context.Context, parameters url.Values, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	return v.result
}

func TestBackchannelAuthenticationHandlerProcessTable(t *testing.T) {
	t.Parallel()

	client := storage_models.NewClient()
	client.ClientId = "client"
	successClient := validators_models.NewClientSecretValidationResult()
	successClient.Client = client

	successValidation := validators_models.NewBackchannelAuthenticationRequestValidationResult()
	successValidation.Request = &storage_models.BackchannelAuthenticationRequest{RequestId: "opaque-request-id"}
	successValidation.ExpiresIn = 300
	successValidation.Interval = 5

	for name, tt := range map[string]struct {
		clientResult  *validators_models.ClientSecretValidationResult
		requestResult *validators_models.BackchannelAuthenticationRequestValidationResult
		wantStatus    int
		wantError     error
	}{
		"success writes CIBA authentication response": {
			clientResult:  successClient,
			requestResult: successValidation,
			wantStatus:    http.StatusOK,
		},
		"client authentication failure writes standard error": {
			clientResult: func() *validators_models.ClientSecretValidationResult {
				result := validators_models.NewClientSecretValidationResult()
				result.Error = wicket.TokenErrorsInvalidClient
				return result
			}(),
			requestResult: successValidation,
			wantStatus:    http.StatusBadRequest,
			wantError:     wicket.TokenErrorsInvalidClient,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			handler := NewBackchannelAuthenticationHandler(
				cibaHandlerClientValidator{result: tt.clientResult},
				cibaHandlerRequestValidator{result: tt.requestResult},
			)
			req := httptest.NewRequest(http.MethodPost, "/connect/ciba", nil)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()

			if err := handler.Process(rec, req); err != nil {
				t.Fatalf("process: %v", err)
			}
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}

			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if tt.wantError != nil {
				if body["error"] != tt.wantError.Error() {
					t.Fatalf("error = %v, want %v", body["error"], tt.wantError)
				}
				return
			}
			if body["auth_req_id"] != "opaque-request-id" {
				t.Fatalf("auth_req_id = %v", body["auth_req_id"])
			}
			if body["expires_in"] != float64(300) || body["interval"] != float64(5) {
				t.Fatalf("response = %#v", body)
			}
		})
	}
}

// A replay registry failure reported by the request validator is answered
// with the fixed server error; the text of the wrapped error, which may carry
// the registry key, never reaches the response.
func TestBackchannelAuthenticationHandlerReplayRegistryUnavailable(t *testing.T) {
	t.Parallel()

	client := storage_models.NewClient()
	client.ClientId = "client"
	clientResult := validators_models.NewClientSecretValidationResult()
	clientResult.Client = client
	failure := fmt.Errorf("%w: registry key secret-key-text", validators.ErrRequestObjectReplayUnavailable)

	handler := NewBackchannelAuthenticationHandler(
		cibaHandlerClientValidator{result: clientResult},
		cibaHandlerRequestValidator{result: validators_models.NewBackchannelAuthenticationRequestValidationError(failure, "")},
	)
	req := httptest.NewRequest(http.MethodPost, "/connect/ciba", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	if err := handler.Process(rec, req); err != nil {
		t.Fatalf("process: %v", err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Body.String(); got != "Internal Server Error\n" {
		t.Fatalf("body = %q", got)
	}
}

// A client authentication failure is answered like the revocation endpoint
// answers it: 401 with a challenge when the client authenticated through the
// Authorization header, 400 otherwise, always invalid_client and never cached.
func TestBackchannelAuthenticationHandlerClientAuthenticationFailure(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		authorization string
		noError       bool
		wantStatus    int
		wantChallenge string
	}{
		"basic header":  {authorization: "Basic Y2xpZW50Ondyb25n", wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="wicket"`},
		"bearer header": {authorization: "Bearer x", wantStatus: http.StatusUnauthorized, wantChallenge: "Bearer"},
		"no header":     {wantStatus: http.StatusBadRequest},
		// A result reporting neither an error nor a client is still a failure.
		"no error and no client": {noError: true, wantStatus: http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			failed := validators_models.NewClientSecretValidationResult()
			if !tt.noError {
				failed.Error = wicket.TokenErrorsInvalidClient
			}
			handler := NewBackchannelAuthenticationHandler(
				cibaHandlerClientValidator{result: failed},
				cibaHandlerRequestValidator{},
			)
			req := httptest.NewRequest(http.MethodPost, "/connect/ciba", nil)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tt.authorization != "" {
				req.Header.Set("Authorization", tt.authorization)
			}
			rec := httptest.NewRecorder()

			if err := handler.Process(rec, req); err != nil {
				t.Fatalf("process: %v", err)
			}
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tt.wantChallenge {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tt.wantChallenge)
			}
			if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if len(body) != 1 || body["error"] != wicket.TokenErrorsInvalidClient.Error() {
				t.Fatalf("body = %#v, want only error invalid_client", body)
			}
		})
	}
}
