// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	models_contexts "github.com/gonewx/wicket/models/contexts"
)

// recordingActiveProfile answers IsActive with active and records the caller.
type recordingActiveProfile struct {
	active  bool
	callers []string
}

func (p *recordingActiveProfile) GetProfileData(*models_contexts.ProfileDataRequestContext) {}

func (p *recordingActiveProfile) IsActive(ctx *models_contexts.IsActiveContext) {
	p.callers = append(p.callers, ctx.Caller)
	ctx.IsActive = p.active
}

// A refresh token stops working once its user is disabled.
func TestRefreshTokenRequestChecksThatTheUserIsActive(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		active  bool
		wantErr error
	}{
		"active user":   {active: true},
		"disabled user": {active: false, wantErr: wicket.TokenErrorsInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			profile := &recordingActiveProfile{active: tc.active}
			f := newTokenGrantFixture(t, withGrantProfile(profile))
			handle := storeGrantTestRefreshToken(t, f, newGrantTestRefreshToken("roclient", f.now))

			result, err := f.validator.ValidateRequest(context.Background(), url.Values{
				wicket.TokenRequestGrantType:    {wicket.GrantTypeRefreshToken},
				wicket.TokenRequestRefreshToken: {handle},
			}, grantTestSecretResult(t, "roclient"))
			if err != nil {
				t.Fatalf("ValidateRequest: %v", err)
			}
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("error = %v, want %v", result.Error, tc.wantErr)
			}
			if len(profile.callers) != 1 || profile.callers[0] != wicket.ProfileIsActiveCallersRefreshTokenValidation {
				t.Fatalf("IsActive callers = %v, want one %q", profile.callers, wicket.ProfileIsActiveCallersRefreshTokenValidation)
			}
		})
	}
}
