// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package extensions

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type payloadClock struct{}

func (payloadClock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

func TestCreateJwtPayloadAuthenticationMethods(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		values  []any
		want    []string
		wantErr bool
	}{
		"strings":             {values: []any{"pwd", "otp", "pwd"}, want: []string{"pwd", "otp"}},
		"string slice":        {values: []any{[]string{"pwd", "mfa"}}, want: []string{"pwd", "mfa"}},
		"decoded json array":  {values: []any{[]any{"pwd", "mfa"}, "otp"}, want: []string{"pwd", "mfa", "otp"}},
		"number":              {values: []any{1}, wantErr: true},
		"array with a number": {values: []any{[]any{"pwd", 1}}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			token := &storage_models.Token{Lifetime: 60}
			for _, value := range tc.values {
				token.Claims = append(token.Claims, claims.NewClaim(
					claims.WithClaimType(wicket.JwtClaimTypesAuthenticationMethod), claims.WithClaimValue(value)))
			}
			payload, err := CreateJwtPayload(token, config_options.NewWicketOptions(), payloadClock{}, slog.New(slog.DiscardHandler))
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			var got []string
			require.NoError(t, payload.Get(wicket.JwtClaimTypesAuthenticationMethod, &got))
			require.Equal(t, tc.want, got)
		})
	}
}
