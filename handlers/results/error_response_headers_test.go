// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
)

// executeForSentHeaders runs the result and returns the response as it was
// sent. Result().Header is the snapshot taken when the status was written, so
// a header set after WriteHeader does not show up in it.
func executeForSentHeaders(t *testing.T, result interface {
	Execute(http.ResponseWriter, *http.Request) error
}) (*http.Response, map[string]any) {
	t.Helper()
	recorder := httptest.NewRecorder()
	if err := result.Execute(recorder, httptest.NewRequest(http.MethodPost, "/connect/token", nil)); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", recorder.Body.String(), err)
	}
	return recorder.Result(), body
}

func assertJsonAndNotCached(t *testing.T, response *http.Response) {
	t.Helper()
	if got := response.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type %q", got)
	}
	if got := response.Header.Values("Cache-Control"); len(got) != 3 || got[0] != "no-store" || got[1] != "no-cache" || got[2] != "max-age=0" {
		t.Fatalf("cache control %q", got)
	}
	if got := response.Header.Get("Pragma"); got != "no-cache" {
		t.Fatalf("pragma %q", got)
	}
}

func TestBadRequestResultSendsJsonNoStoreHeaders(t *testing.T) {
	t.Parallel()
	response, body := executeForSentHeaders(t, NewBadRequestResult(wicket.TokenErrorsInvalidRequest, "bad form"))
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", response.StatusCode)
	}
	assertJsonAndNotCached(t, response)
	if body["error"] != "invalid_request" || body["error_description"] != "bad form" || len(body) != 2 {
		t.Fatalf("body %v", body)
	}
}

func TestTokenRevocationErrorResultSendsJsonNoStoreHeaders(t *testing.T) {
	t.Parallel()
	response, body := executeForSentHeaders(t, NewTokenRevocationErrorResult(wicket.RevocationErrorsUnsupportedTokenType))
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", response.StatusCode)
	}
	assertJsonAndNotCached(t, response)
	if body["error"] != wicket.RevocationErrorsUnsupportedTokenType.Error() || len(body) != 1 {
		t.Fatalf("body %v", body)
	}
}

func TestClientAuthenticationErrorResultSendsJsonNoStoreHeaders(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		challenge  string
		wantStatus int
	}{
		"without a challenge": {challenge: "", wantStatus: http.StatusBadRequest},
		"with a challenge":    {challenge: `Basic realm="wicket"`, wantStatus: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			response, body := executeForSentHeaders(t, NewClientAuthenticationErrorResult(tt.challenge))
			if response.StatusCode != tt.wantStatus {
				t.Fatalf("status %d", response.StatusCode)
			}
			assertJsonAndNotCached(t, response)
			if got := response.Header.Get("WWW-Authenticate"); got != tt.challenge {
				t.Fatalf("challenge %q", got)
			}
			if body["error"] != "invalid_client" || len(body) != 1 {
				t.Fatalf("body %v", body)
			}
		})
	}
}
