// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth/jwt"
)

// Options.Audience applies while the validation parameters name no audience.
func TestBearerAudienceOption(t *testing.T) {
	t.Parallel()

	key := newSigningKey(t, strings.Repeat("a", 128), testKid)
	for name, tc := range map[string]struct {
		audience      string
		validAudience string
		want          int
	}{
		"option matches":              {audience: testAudience, want: http.StatusOK},
		"option does not match":       {audience: "other-api", want: http.StatusUnauthorized},
		"parameters take precedence":  {audience: "other-api", validAudience: testAudience, want: http.StatusOK},
		"no audience check by either": {want: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := newTestOptions(t, keySet(t, key), func(o *jwt.Options) {
				o.Audience = tc.audience
				o.TokenValidationParameters.ValidAudience = tc.validAudience
			})
			response := serve(t, opts, "Bearer "+signToken(t, key, nil), protectedEndpoint())
			require.Equal(t, tc.want, response.Code)
			require.Equal(t, tc.validAudience, opts.TokenValidationParameters.ValidAudience, "shared options stay unchanged")
		})
	}
}
