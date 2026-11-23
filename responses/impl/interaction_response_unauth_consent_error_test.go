// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// TestHandleUnauthenticatedConsentErrorReturnsError covers DW-414: an answer
// carrying an error recorded for an unauthenticated user (a login page cancelled
// through DenyAuthorization) must reach the client instead of the login page.
func TestHandleUnauthenticatedConsentErrorReturnsError(t *testing.T) {
	t.Parallel()

	now := time.Date(2020, 2, 3, 9, 0, 0, 0, time.UTC)

	withError := func(e messages.AuthorizationError, description string) *messages.ConsentResponse {
		c := messages.NewConsentResponse()
		c.Error = &e
		c.ErrorDescription = description
		return c
	}
	granted := messages.NewConsentResponse()
	granted.ScopesValuesConsented = []string{"openid", "read", "write"}

	cases := map[string]struct {
		setup       func(*validators_models.ValidatedAuthorizeRequest)
		consent     *messages.ConsentResponse
		wantErr     error
		wantDesc    string
		wantIsLogin bool
	}{
		"unauthenticated with access_denied answer": {
			consent:  withError(messages.AccessDenied, "d"),
			wantErr:  wicket.AuthorizeErrorsAccessDenied,
			wantDesc: "d",
		},
		"unauthenticated with another error answer": {
			consent: withError(messages.TemporarilyUnavailable, ""),
			wantErr: wicket.AuthorizeErrorsTemporarilyUnavailable,
		},
		"unauthenticated without an answer": {
			consent:     nil,
			wantIsLogin: true,
		},
		"unauthenticated with a granted answer": {
			consent:     granted,
			wantIsLogin: true,
		},
		"unauthenticated with a denial carrying no error": {
			consent:     messages.NewConsentResponse(),
			wantIsLogin: true,
		},
		"prompt none returns the answer error rather than login_required": {
			setup: func(r *validators_models.ValidatedAuthorizeRequest) {
				r.PromptModes = []string{wicket.PromptModesNone}
			},
			consent: withError(messages.AccessDenied, ""),
			wantErr: wicket.AuthorizeErrorsAccessDenied,
		},
		"nil subject with access_denied answer": {
			setup: func(r *validators_models.ValidatedAuthorizeRequest) {
				r.Subject = nil
			},
			consent: withError(messages.AccessDenied, ""),
			wantErr: wicket.AuthorizeErrorsAccessDenied,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			req := consentRequest(t)
			if tc.setup != nil {
				tc.setup(req)
			}
			g := buildGenerator(fixedClock(now), common.NewMockConsentService(), common.NewMockProfileService())

			resp := g.Handle(context.Background(), req, tc.consent)

			if tc.wantErr == nil {
				if resp.Error != nil {
					t.Fatalf("Error = %v, want none", resp.Error)
				}
			} else if !errors.Is(resp.Error, tc.wantErr) {
				t.Fatalf("Error = %v, want %v", resp.Error, tc.wantErr)
			}
			if resp.ErrorDescription != tc.wantDesc {
				t.Fatalf("ErrorDescription = %q, want %q", resp.ErrorDescription, tc.wantDesc)
			}
			if resp.IsLogin != tc.wantIsLogin {
				t.Fatalf("IsLogin = %v, want %v", resp.IsLogin, tc.wantIsLogin)
			}
		})
	}
}

// TestHandleAuthenticatedConsentErrorKeepsConsentStage locks the DW-414 boundary:
// an authenticated user's answer is still judged by HandleConsent, so a client
// that needs no consent succeeds even with a refusal answer present.
func TestHandleAuthenticatedConsentErrorKeepsConsentStage(t *testing.T) {
	t.Parallel()

	now := time.Date(2020, 2, 3, 9, 0, 0, 0, time.UTC)
	req := consentRequest(t)
	req.Subject = localSubject(t, nil)
	consentService := common.NewMockConsentService()
	consentService.RequiresConsentResult = false
	g := buildGenerator(fixedClock(now), consentService, common.NewMockProfileService())

	denied := messages.AccessDenied
	consent := messages.NewConsentResponse()
	consent.Error = &denied
	consent.ErrorDescription = "d"

	resp := g.Handle(context.Background(), req, consent)

	if resp.Error != nil {
		t.Fatalf("Error = %v, want none", resp.Error)
	}
	if resp.IsLogin || resp.IsConsent || resp.IsRedirect() {
		t.Fatalf("response = %+v, want a plain success", resp)
	}
}
