// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// tokenAnswers is a token validator of the host that answers with one error,
// or not at all.
type tokenAnswers struct {
	drop bool
	err  error
}

func (a tokenAnswers) ValidateAccessToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if a.drop {
		return nil
	}
	r.Error = a.err
	return r
}

func (a tokenAnswers) ValidateIdentityToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	return a.ValidateAccessToken(r)
}

// listError cannot be compared.
type listError []string

func (listError) Error() string { return "detail of the host" }

var customTokenAnswers = map[string]struct {
	answer    tokenAnswers
	status    int
	challenge string
	// fault is the record of the host's own failure, "" when it refused the
	// token as intended.
	fault, errorType string
}{
	"no result":                 {tokenAnswers{drop: true}, 401, "invalid_token", "custom token validator left no result", ""},
	"a database error":          {tokenAnswers{err: errors.New("detail of the host")}, 401, "invalid_token", "custom token validator failed", "*errors.errorString"},
	"an error without equality": {tokenAnswers{err: listError{"a"}}, 401, "invalid_token", "custom token validator failed", "di_test.listError"},
	"a refusal":                 {tokenAnswers{err: wicket.ProtectedResourceErrorsInvalidToken}, 401, "invalid_token", "", ""},
	"a wrapped refusal":         {tokenAnswers{err: fmt.Errorf("detail of the host: %w", wicket.ProtectedResourceErrorsInvalidToken)}, 401, "invalid_token", "", ""},
	"a wrapped lack of scope":   {tokenAnswers{err: fmt.Errorf("detail of the host: %w", wicket.ProtectedResourceErrorsInsufficientScope)}, 403, "insufficient_scope", "", ""},
	"a wrapped invalid request": {tokenAnswers{err: fmt.Errorf("detail of the host: %w", wicket.ProtectedResourceErrorsInvalidRequest)}, 400, "invalid_request", "", ""},
	"a wrapped expiry":          {tokenAnswers{err: fmt.Errorf("detail of the host: %w", wicket.ProtectedResourceErrorsExpiredToken)}, 401, "The access token expired", "", ""},
}

func requireTokenValidatorLog(t *testing.T, records []recordedEntry, fault, errorType string) {
	t.Helper()
	faults := atLeast(records, slog.LevelError)
	if fault == "" {
		if len(faults) != 0 {
			t.Errorf("a refusal is logged as a fault: %v", faults)
		}
	} else if len(faults) != 1 || faults[0].message != fault || errorType != "" && faults[0].attrs["errorType"].String() != errorType {
		t.Errorf("faults %v, want one %q of type %q", faults, fault, errorType)
	}
	if strings.Contains(fmt.Sprint(records), "detail of the host") {
		t.Errorf("the log holds the text of the error: %v", records)
	}
}

// The validator of the host decides about tokens. That it fails is a fault
// of the server; that it refuses a token is not.
func TestCustomTokenValidatorFailureLog(t *testing.T) {
	for name, tc := range customTokenAnswers {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.config.SetCustomTokenValidator(tc.answer)
				s.config.SetResourceOwnerValidator(passwords{})
			})
			_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "openid")
			log.take()
			r := httptest.NewRequest("GET", "https://issuer.example/connect/userinfo", nil)
			r.Header.Set("Authorization", fmt.Sprint("Bearer ", body["access_token"]))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if challenge := w.Header().Get("WWW-Authenticate"); w.Code != tc.status || !strings.Contains(challenge, tc.challenge) {
				t.Errorf("%d %q, want %d with %q", w.Code, challenge, tc.status, tc.challenge)
			}
			requireTokenValidatorLog(t, log.take(), tc.fault, tc.errorType)
		})
	}
}

// The same holds for identity tokens, which come back as hints.
func TestCustomTokenValidatorFailureLogOfAnIdentityToken(t *testing.T) {
	for name, tc := range customTokenAnswers {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			h, storeCode := codeServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.config.SetCustomTokenValidator(tc.answer)
			})
			storeCode("the-code")
			_, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb")
			hint, _ := body["id_token"].(string)
			if hint == "" {
				t.Fatalf("no identity token: %v", body)
			}
			log.take()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", authorizeUrl+"&id_token_hint="+hint, nil))
			if location := w.Header().Get("Location"); !strings.Contains(location, "error=login_required") {
				t.Errorf("%d %s", w.Code, location)
			}
			requireTokenValidatorLog(t, log.take(), tc.fault, tc.errorType)
		})
	}
}
