// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
)

// The token request validator refuses an authorization code without writing
// the code handle to the log; an infrastructure failure still carries its
// error text.
func TestTokenRequestValidatorAuthorizationCodeLogCarriesNoCode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		handle      string
		store       bool
		failingTake bool
		creation    time.Duration
		lifetime    int
		wantInfra   bool
		redeemer    string
		wantLevel   slog.Level
		wantMessage string
		wantAttrs   []slog.Attr
	}{
		{
			name:        "code of another client",
			handle:      "aclog-token-log-foreign-code-handle-sentinel",
			store:       true,
			lifetime:    60,
			redeemer:    "codeclient.pkce",
			wantLevel:   slog.LevelWarn,
			wantMessage: "Client is trying to use a code from a different client",
		},
		{
			name:        "code not found",
			handle:      "aclog-token-log-missing-code-handle-sentinel",
			wantMessage: "Invalid authorization code",
		},
		{
			name:        "code store failure",
			handle:      "aclog-token-log-infra-code-handle-sentinel",
			failingTake: true,
			wantInfra:   true,
			wantLevel:   slog.LevelError,
			wantMessage: "Error loading authorization code",
			wantAttrs:   []slog.Attr{slog.String("errorType", fmt.Sprintf("%T", errTakeUnavailable))},
		},
		{
			name:        "code lifetime elapsed",
			handle:      "aclog-token-log-expired-code-handle-sentinel",
			store:       true,
			creation:    -10 * time.Minute,
			lifetime:    60,
			wantMessage: "Authorization code expired",
		},
		{
			name:     "client code lifetime elapsed",
			handle:   "aclog-token-log-client-expired-code-handle-sentinel",
			store:    true,
			creation: -2 * time.Minute,
			// The code itself is still within its own lifetime; the client's
			// shorter AuthorizationCodeLifetime (60s) has elapsed.
			lifetime:    3600,
			wantMessage: "Authorization code is expired",
		},
	}

	for _, format := range logCaptureFormats {
		for _, tc := range cases {
			t.Run(format.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				var logs bytes.Buffer
				f := newTokenGrantFixture(t)
				f.validator.Logger = newCaptureLogger(format.newHandler, &logs)

				code := newGrantTestAuthorizationCode("codeclient", f.now.Add(tc.creation))
				if tc.lifetime != 0 {
					code.Lifetime = tc.lifetime
				}
				if tc.store {
					if err := f.authorizationCodes.StoreAuthorizationCode(context.Background(), tc.handle, code); err != nil {
						t.Fatalf("store authorization code: %v", err)
					}
				}
				if tc.failingTake {
					f.validator.AuthorizationCodeStore = &scriptedTakeStore{takeErr: errTakeUnavailable}
				}

				result, err := f.validator.ValidateRequest(context.Background(), redemptionParameters(tc.handle, code), grantTestSecretResult(t, cmp.Or(tc.redeemer, "codeclient")))
				if tc.wantInfra {
					if !errors.Is(err, errTakeUnavailable) {
						t.Fatalf("error = %v, want %v", err, errTakeUnavailable)
					}
				} else {
					if err != nil {
						t.Fatalf("infrastructure error: %v", err)
					}
					if !errors.Is(result.Error, wicket.TokenErrorsInvalidGrant) {
						t.Fatalf("result error = %v, want %v", result.Error, wicket.TokenErrorsInvalidGrant)
					}
				}

				records := capturedRecords(&logs, tc.wantMessage)
				if len(records) != 1 {
					t.Fatalf("records of %q = %d, want 1: %s", tc.wantMessage, len(records), logs.String())
				}
				if want := renderLogRecord(format.newHandler, tc.wantLevel, tc.wantMessage, tc.wantAttrs...); records[0] != want {
					t.Errorf("record = %s, want %s", records[0], want)
				}

				if strings.Contains(logs.String(), tc.handle) {
					t.Errorf("log carries the code handle %q: %s", tc.handle, logs.String())
				}
			})
		}
	}
}
