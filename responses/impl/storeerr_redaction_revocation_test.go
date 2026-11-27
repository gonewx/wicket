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
	"time"

	"github.com/gonewx/wicket"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// TestStoreErrRedactionTokensRevocationResponseGenerator drives Handle
// through every failing refresh token store and reference token store call:
// the error reads the fixed text and reaches the echo store error, and
// neither the error nor the log carries the echo marker, the submitted
// handle or the subject.
func TestStoreErrRedactionTokensRevocationResponseGenerator(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		hint       string
		references storeerrecho.Failing
		refresh    storeerrecho.Failing
		want       string
	}{
		{"reference read", wicket.TokenTypeHintsAccessToken, storeerrecho.Only("GetReferenceToken"), nil, referenceTokenRevocationReadFailureMessage},
		{"reference remove", wicket.TokenTypeHintsAccessToken, storeerrecho.Only("RemoveReferenceToken"), nil, referenceTokenRevocationRemoveFailureMessage},
		{"refresh read", wicket.TokenTypeHintsRefreshToken, nil, storeerrecho.Only("GetRefreshToken"), refreshTokenRevocationReadFailureMessage},
		{"reference remove all", wicket.TokenTypeHintsRefreshToken, storeerrecho.Only("RemoveReferenceTokens"), nil, referenceTokenRevocationRemoveAllFailureMessage},
		{"refresh remove", wicket.TokenTypeHintsRefreshToken, nil, storeerrecho.Only("RemoveRefreshToken"), refreshTokenRevocationRemoveFailureMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			referenceInner := storage_impl.NewReferenceTokenStore()
			refreshInner := storage_impl.NewRefreshTokenStore()
			if tc.hint == wicket.TokenTypeHintsAccessToken {
				if err := referenceInner.StoreReferenceToken(ctx, raceHandle, raceReferenceToken()); err != nil {
					t.Fatal(err)
				}
			} else {
				refresh := storage_models.NewRefreshToken()
				refresh.ClientId = raceClientId
				refresh.Subject = raceSubject()
				refresh.CreationTime = time.Now().UTC()
				refresh.Lifetime = 3600
				if err := refreshInner.StoreRefreshToken(ctx, raceHandle, refresh); err != nil {
					t.Fatal(err)
				}
			}
			references := &storeerrecho.ReferenceTokenStore{Inner: referenceInner, Fail: tc.references}
			refreshTokens := &storeerrecho.RefreshTokenStore{Inner: refreshInner, Fail: tc.refresh}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			generator := NewTokenRevocationResponseGenerator(references, refreshTokens, logger)

			response, err := generator.Handle(ctx, raceValidationResult(tc.hint))
			if response != nil {
				t.Fatalf("response %+v for a failed store call", response)
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if !errors.Is(err, storeerrecho.ErrEcho) {
				t.Fatalf("errors.Is does not reach the echo store error: %v", err)
			}
			for name, text := range map[string]string{"error": err.Error(), "log": logs.String()} {
				if leaks := storeerrecho.Leaks(text, raceHandle, raceSubjectId); len(leaks) > 0 {
					t.Fatalf("%s carries %q:\n%s", name, leaks, text)
				}
			}
			if !strings.Contains(logs.String(), "errorType=*storeerrecho.Error") {
				t.Fatalf("the failure was not logged with its type:\n%s", logs.String())
			}
		})
	}
}
