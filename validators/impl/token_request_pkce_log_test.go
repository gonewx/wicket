// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// The token request validator refuses a failed proof key exchange without
// writing the code verifier or the stored code challenge to the log; only the
// challenge method is kept.
func TestTokenRequestValidatorPkceLogCarriesNoProofKey(t *testing.T) {
	t.Parallel()

	const (
		// Both verifiers pass the presence, length (43-128) and method
		// checks, so the record under test is the one reached.
		unexpectedVerifier = "pkcelog-unexpected-verifier-sentinel-0123456789-abcdefghij"
		mismatchVerifier   = "pkcelog-mismatch-verifier-sentinel-0123456789-abcdefghijklm"
		challengeSentinel  = "pkcelog-stored-challenge-sentinel-0123456789"
	)

	cases := []struct {
		name            string
		challenge       string
		challengeMethod string
		verifier        string
		wantMessage     string
		wantAttrs       []slog.Attr
		sentinels       []string
	}{
		{
			name:        "verifier without proof key",
			verifier:    unexpectedVerifier,
			wantMessage: "Unexpected code_verifier: This happens when the client is trying to use PKCE, but it is not enabled. Set RequirePkce to true.",
			sentinels:   []string{unexpectedVerifier},
		},
		{
			name:            "verifier does not match challenge",
			challenge:       challengeSentinel,
			challengeMethod: wicket.CodeChallengeMethodsSha256,
			verifier:        mismatchVerifier,
			wantMessage:     "Transformed code verifier does not match code challenge",
			wantAttrs:       []slog.Attr{slog.String("codeChallengeMethod", wicket.CodeChallengeMethodsSha256)},
			sentinels:       []string{mismatchVerifier, challengeSentinel},
		},
	}

	for _, format := range logCaptureFormats {
		for _, tc := range cases {
			t.Run(format.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				var logs bytes.Buffer
				f := newTokenGrantFixture(t)
				f.validator.Logger = newCaptureLogger(format.newHandler, &logs)

				// The fixture client "codeclient" does not require a proof
				// key, so only the stored challenge enables the check.
				if client := grantTestClient(t, "codeclient"); client.RequirePkce {
					t.Fatalf("fixture client codeclient requires a proof key")
				}

				code := newGrantTestAuthorizationCode("codeclient", f.now)
				code.CodeChallenge = tc.challenge
				code.CodeChallengeMethod = tc.challengeMethod
				handle := storeGrantTestAuthorizationCode(t, f, code)

				parameters := redemptionParameters(handle, code)
				parameters.Set(wicket.TokenRequestCodeVerifier, tc.verifier)

				result, err := f.validator.ValidateRequest(context.Background(), parameters, grantTestSecretResult(t, "codeclient"))
				if err != nil {
					t.Fatalf("infrastructure error: %v", err)
				}
				if !errors.Is(result.Error, wicket.TokenErrorsInvalidGrant) {
					t.Fatalf("result error = %v, want %v", result.Error, wicket.TokenErrorsInvalidGrant)
				}

				records := capturedRecords(&logs, tc.wantMessage)
				if len(records) != 1 {
					t.Fatalf("records of %q = %d, want 1: %s", tc.wantMessage, len(records), logs.String())
				}
				if want := renderLogRecord(format.newHandler, slog.LevelError, tc.wantMessage, tc.wantAttrs...); records[0] != want {
					t.Errorf("record = %s, want %s", records[0], want)
				}

				for _, sentinel := range tc.sentinels {
					if strings.Contains(logs.String(), sentinel) {
						t.Errorf("log carries the proof key value %q: %s", sentinel, logs.String())
					}
				}
			})
		}
	}
}
