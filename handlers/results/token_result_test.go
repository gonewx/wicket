// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	responses_models "github.com/gonewx/wicket/responses/models"
)

// RFC 6749 section 5.1: tokens that were not issued are absent from the
// response, not empty.
func TestTokenResultOmitsTokensThatWereNotIssued(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		response *responses_models.TokenResponse
		present  map[string]any
		absent   []string
	}{
		"access token only": {
			response: &responses_models.TokenResponse{AccessToken: "at"},
			present:  map[string]any{"access_token": "at"},
			absent:   []string{"id_token", "refresh_token"},
		},
		"all tokens": {
			response: &responses_models.TokenResponse{AccessToken: "at", IdentityToken: "it", RefreshToken: "rt"},
			present:  map[string]any{"access_token": "at", "id_token": "it", "refresh_token": "rt"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorder := httptest.NewRecorder()
			require.NoError(t, NewTokenResult(tc.response).Execute(recorder, httptest.NewRequest("POST", "/connect/token", nil)))
			var body map[string]any
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
			for member, want := range tc.present {
				require.Equal(t, want, body[member])
			}
			for _, member := range tc.absent {
				require.NotContains(t, body, member)
			}
		})
	}
}
