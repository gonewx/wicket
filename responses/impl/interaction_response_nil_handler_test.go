// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var nilHandlerClock = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// TestHandleFallsBackWhenStageHandlersAreNil covers DW-162: a generator whose
// loginHandler/consentHandler seam is nil (zero value, struct literal, or a
// handler cleared after construction) must fall back to its own HandleLogin /
// HandleConsent instead of panicking, and must answer exactly like a generator
// built through NewAuthorizeInteractionResponseGenerator.
func TestHandleFallsBackWhenStageHandlersAreNil(t *testing.T) {
	t.Parallel()

	unauthenticated := func(t *testing.T) *validators_models.ValidatedAuthorizeRequest {
		t.Helper()
		req := validators_models.NewValidatedAuthorizeRequest()
		req.Subject = claims.NewClaimsPrincipal()
		return req
	}
	unauthenticatedPromptNone := func(t *testing.T) *validators_models.ValidatedAuthorizeRequest {
		t.Helper()
		req := unauthenticated(t)
		req.PromptModes = []string{wicket.PromptModesNone}
		return req
	}
	authenticatedPromptConsent := func(t *testing.T) *validators_models.ValidatedAuthorizeRequest {
		t.Helper()
		req := validators_models.NewValidatedAuthorizeRequest()
		req.Subject = localSubject(t, nil)
		req.PromptModes = []string{wicket.PromptModesConsent}
		return req
	}
	constructed := func() *AuthorizeInteractionResponseGenerator {
		return buildGenerator(fixedClock(nilHandlerClock), common.NewMockConsentService(), common.NewMockProfileService())
	}

	cases := map[string]struct {
		generator func() *AuthorizeInteractionResponseGenerator
		request   func(*testing.T) *validators_models.ValidatedAuthorizeRequest
		want      responses_models.InteractionResponse
	}{
		"zero value, unauthenticated subject": {
			generator: func() *AuthorizeInteractionResponseGenerator { return &AuthorizeInteractionResponseGenerator{} },
			request:   unauthenticated,
			want:      responses_models.InteractionResponse{IsLogin: true},
		},
		"zero value, prompt=none unauthenticated": {
			generator: func() *AuthorizeInteractionResponseGenerator { return &AuthorizeInteractionResponseGenerator{} },
			request:   unauthenticatedPromptNone,
			want:      responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsLoginRequired},
		},
		"literal with dependencies, both handlers missing": {
			generator: func() *AuthorizeInteractionResponseGenerator {
				return &AuthorizeInteractionResponseGenerator{
					logger:  common.NewTestLogger(),
					clock:   fixedClock(nilHandlerClock),
					options: config_options.NewWicketOptions(),
					consent: common.NewMockConsentService(),
					profile: common.NewMockProfileService(),
				}
			},
			request: authenticatedPromptConsent,
			want:    responses_models.InteractionResponse{IsConsent: true},
		},
		"constructed, loginHandler cleared": {
			generator: func() *AuthorizeInteractionResponseGenerator {
				g := constructed()
				g.loginHandler = nil
				return g
			},
			request: authenticatedPromptConsent,
			want:    responses_models.InteractionResponse{IsConsent: true},
		},
		"constructed, consentHandler cleared": {
			generator: func() *AuthorizeInteractionResponseGenerator {
				g := constructed()
				g.consentHandler = nil
				return g
			},
			request: authenticatedPromptConsent,
			want:    responses_models.InteractionResponse{IsConsent: true},
		},
	}

	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := handleWithoutPanic(t, tc.generator(), tc.request(t))
			baseline := handleWithoutPanic(t, constructed(), tc.request(t))

			if !reflect.DeepEqual(*got, *baseline) {
				t.Errorf("nil-handler response %+v differs from constructed response %+v", *got, *baseline)
			}
			assertInteractionResponse(t, "nil-handler generator", got, tc.want)
			assertInteractionResponse(t, "constructed generator", baseline, tc.want)
		})
	}
}

// handleWithoutPanic calls Handle and turns a panic into a test failure.
func handleWithoutPanic(t *testing.T, g *AuthorizeInteractionResponseGenerator, req *validators_models.ValidatedAuthorizeRequest) (resp *responses_models.InteractionResponse) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Handle panicked: %v", r)
		}
	}()
	resp = g.Handle(context.Background(), req, nil)
	if resp == nil {
		t.Fatalf("Handle returned nil response")
	}
	return resp
}

func assertInteractionResponse(t *testing.T, label string, got *responses_models.InteractionResponse, want responses_models.InteractionResponse) {
	t.Helper()
	if got.IsLogin != want.IsLogin {
		t.Errorf("%s: IsLogin = %v, want %v", label, got.IsLogin, want.IsLogin)
	}
	if got.IsConsent != want.IsConsent {
		t.Errorf("%s: IsConsent = %v, want %v", label, got.IsConsent, want.IsConsent)
	}
	if got.RedirectUrl != want.RedirectUrl {
		t.Errorf("%s: RedirectUrl = %q, want %q", label, got.RedirectUrl, want.RedirectUrl)
	}
	if want.Error == nil {
		if got.Error != nil {
			t.Errorf("%s: Error = %v, want nil", label, got.Error)
		}
	} else if !errors.Is(got.Error, want.Error) {
		t.Errorf("%s: Error = %v, want %v", label, got.Error, want.Error)
	}
}
