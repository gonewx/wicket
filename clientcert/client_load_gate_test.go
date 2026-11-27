// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientcert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type erroringClients struct{ err error }

func (s erroringClients) FindClientById(context.Context, string) (*storage_models.Client, error) {
	return nil, s.err
}

func TestClientLoadErrorsAreClassified(t *testing.T) {
	t.Parallel()

	infrastructure := errors.New("connection refused")
	tests := map[string]struct {
		err         error
		unavailable bool
	}{
		"not found goes to the inner validator": {err: storage.ErrNotFound},
		"invalid configuration goes to the inner validator": {
			err: fmt.Errorf("%w: client %q", storage.ErrInvalidClientConfiguration, pkiClientId),
		},
		"infrastructure failure is unavailable": {err: infrastructure, unavailable: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			a := NewClientAuthenticator(f.inner, erroringClients{err: tc.err}, nil, Options{TrustedAuthorities: poolOf(f.root.cert)},
				func(string) bool { return true }, fixedClock{now: testNow}, logger)

			result := a.Validate(tlsRequest(url.Values{"client_id": {pkiClientId}}, f.leaf.cert, f.intermediate.cert))
			if tc.unavailable {
				if !errors.Is(result.Error, clientassertion.ErrAuthenticationUnavailable) || !errors.Is(result.Error, tc.err) {
					t.Fatalf("result error = %v, want unavailable wrapping %v", result.Error, tc.err)
				}
				if errors.Is(result.Error, wicket.TokenErrorsInvalidClient) {
					t.Fatalf("store failure reported as invalid_client: %v", result.Error)
				}
				if f.inner.calls.Load() != 0 {
					t.Fatalf("inner validator ran after a store failure")
				}
				assertClientLoadFailureLogged(t, logs.String(), tc.err)
				return
			}
			if f.inner.calls.Load() != 1 {
				t.Fatalf("inner validator calls = %d, want 1", f.inner.calls.Load())
			}
			if errors.Is(result.Error, clientassertion.ErrAuthenticationUnavailable) {
				t.Fatalf("rejected client reported as unavailable: %v", result.Error)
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
		if !strings.Contains(line, " errorType="+fmt.Sprintf("%T", storeErr)) || strings.Contains(line, " error=") || strings.Contains(line, storeErr.Error()) {
			t.Errorf("record %q, want errorType=%T only", line, storeErr)
		}
	}
	if !found {
		t.Errorf("no client load failure record in log: %s", logs)
	}
}
