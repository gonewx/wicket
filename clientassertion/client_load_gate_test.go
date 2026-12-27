// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientassertion

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type erroringClientStore struct{ err error }

func (s erroringClientStore) FindClientById(context.Context, string) (*storage_models.Client, error) {
	return nil, s.err
}

func TestClientAuthenticatorClassifiesClientLoadErrors(t *testing.T) {
	infrastructure := errors.New("connection refused")
	tests := map[string]struct {
		err         error
		unavailable bool
	}{
		"not found is invalid_client": {err: storage.ErrNotFound},
		"invalid configuration is invalid_client": {
			err: fmt.Errorf("%w: client %q", storage.ErrInvalidClientConfiguration, "assertion-client"),
		},
		"infrastructure failure is unavailable": {err: infrastructure, unavailable: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := newClientScene(t)
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			authenticator := NewClientAuthenticator(s.inner, parserChain(), erroringClientStore{err: tc.err}, s.f.verifier, fixedIssuer(testAudience), logger)

			result := authenticator.Validate(formRequest(assertionValues(s.assertion(t, "assertion-client"))))
			if tc.unavailable {
				if result == nil || !errors.Is(result.Error, ErrAuthenticationUnavailable) || !errors.Is(result.Error, tc.err) {
					t.Fatalf("got %+v, want unavailable wrapping %v", result, tc.err)
				}
				if errors.Is(result.Error, wicket.TokenErrorsInvalidClient) || result.Client != nil {
					t.Fatalf("store failure reported as invalid_client: %+v", result)
				}
				assertClientLoadFailureLogged(t, logs.String(), tc.err)
			} else {
				mustFailAsInvalidClient(t, result)
			}
			if s.inner.calls != 0 || s.f.registry.callCount() != 0 {
				t.Fatalf("inner calls %d, registry calls %d", s.inner.calls, s.f.registry.callCount())
			}
		})
	}
}

// assertClientLoadFailureLogged fails unless logs, written by a text handler,
// hold the client load failure record naming the store error's Go type under
// errorType, with no error attribute and without the store error's text
// (DW-614).
func assertClientLoadFailureLogged(t *testing.T, logs string, storeErr error) {
	t.Helper()
	const message = "msg=\"client store failed while loading client\""
	found := false
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, message) {
			continue
		}
		found = true
		if !strings.Contains(line, "level=ERROR ") || !strings.Contains(line, " errorType="+fmt.Sprintf("%T", storeErr)) || strings.Contains(line, " error=") || strings.Contains(line, storeErr.Error()) {
			t.Errorf("record %q, want errorType=%T only, at ERROR", line, storeErr)
		}
	}
	if !found {
		t.Errorf("no client load failure record in log: %s", logs)
	}
}
