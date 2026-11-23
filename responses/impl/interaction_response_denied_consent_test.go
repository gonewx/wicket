// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// TestHandleUnauthenticatedConsentErrorReturnsError covers DW-414/DW-416: an
// answer that does not grant the request, recorded for an unauthenticated user
// (a login page cancelled through DenyAuthorization), must reach the client
// instead of the login page; one carrying no error maps to access_denied.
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
			consent: messages.NewConsentResponse(),
			wantErr: wicket.AuthorizeErrorsAccessDenied,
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

// TestHandleDeniedConsentReturnsErrorRegardlessOfStage covers DW-416: any answer
// that does not grant the request is returned to the client as an error whatever
// the login state, the client's consent requirement, prompt (none, login) or
// max_age=0, including a session the login stage would accept as is.
func TestHandleDeniedConsentReturnsErrorRegardlessOfStage(t *testing.T) {
	t.Parallel()

	now := time.Date(2020, 2, 3, 9, 0, 0, 0, time.UTC)
	// authenticated a minute ago: active and within any client SSO lifetime, but
	// older than max_age=0, so the login stage alone would demand a fresh login.
	authTime := now.Add(-time.Minute)

	type subjectCase struct {
		name  string
		build func(*testing.T) *validators_models.ValidatedAuthorizeRequest
	}
	subjects := []subjectCase{
		{"authenticated", func(t *testing.T) *validators_models.ValidatedAuthorizeRequest {
			req := consentRequest(t)
			req.Subject = localSubject(t, &authTime)
			return req
		}},
		{"unauthenticated", consentRequest},
	}
	type answerCase struct {
		name     string
		build    func() *messages.ConsentResponse
		wantErr  error
		wantDesc string
	}
	answers := []answerCase{
		{"with access_denied error", func() *messages.ConsentResponse {
			c := messages.NewConsentResponse()
			denied := messages.AccessDenied
			c.Error = &denied
			c.ErrorDescription = "d"
			return c
		}, wicket.AuthorizeErrorsAccessDenied, "d"},
		{"without error", messages.NewConsentResponse, wicket.AuthorizeErrorsAccessDenied, ""},
		{"with temporarily_unavailable error", func() *messages.ConsentResponse {
			c := messages.NewConsentResponse()
			unavailable := messages.TemporarilyUnavailable
			c.Error = &unavailable
			c.ErrorDescription = "busy"
			return c
		}, wicket.AuthorizeErrorsTemporarilyUnavailable, "busy"},
		{"with scopes and access_denied error", func() *messages.ConsentResponse {
			c := messages.NewConsentResponse()
			c.ScopesValuesConsented = []string{"openid", "read", "write"}
			denied := messages.AccessDenied
			c.Error = &denied
			return c
		}, wicket.AuthorizeErrorsAccessDenied, ""},
	}
	stages := map[string]func(*validators_models.ValidatedAuthorizeRequest){
		"no prompt": func(*validators_models.ValidatedAuthorizeRequest) {},
		"prompt none": func(r *validators_models.ValidatedAuthorizeRequest) {
			r.PromptModes = []string{wicket.PromptModesNone}
		},
		"prompt login": func(r *validators_models.ValidatedAuthorizeRequest) {
			r.PromptModes = []string{wicket.PromptModesLogin}
			r.Raw = url.Values{wicket.AuthorizeRequestPrompt: {wicket.PromptModesLogin}}
		},
		"max_age 0": func(r *validators_models.ValidatedAuthorizeRequest) {
			zero := 0
			r.MaxAge = &zero
		},
	}

	for _, sc := range subjects {
		for _, requiresConsent := range []bool{true, false} {
			for _, ac := range answers {
				for stageName, stage := range stages {
					name := fmt.Sprintf("%s/requires consent %v/%s/%s", sc.name, requiresConsent, ac.name, stageName)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						req := sc.build(t)
						stage(req)
						consentService := common.NewMockConsentService()
						consentService.RequiresConsentResult = requiresConsent
						g := buildGenerator(fixedClock(now), consentService, common.NewMockProfileService())

						resp := g.Handle(context.Background(), req, ac.build())

						if !errors.Is(resp.Error, ac.wantErr) {
							t.Fatalf("Error = %v, want %v", resp.Error, ac.wantErr)
						}
						if resp.ErrorDescription != ac.wantDesc {
							t.Fatalf("ErrorDescription = %q, want %q", resp.ErrorDescription, ac.wantDesc)
						}
						if resp.IsLogin || resp.IsConsent || resp.IsRedirect() {
							t.Fatalf("response = %+v, want an error only", resp)
						}
					})
				}
			}
		}
	}
}

// TestHandleAuthenticatedGrantedConsentUnchanged locks the DW-416 boundary: a
// granted answer still goes through the login and consent stages.
func TestHandleAuthenticatedGrantedConsentUnchanged(t *testing.T) {
	t.Parallel()

	now := time.Date(2020, 2, 3, 9, 0, 0, 0, time.UTC)
	authTime := now.Add(-time.Minute)
	granted := func() *messages.ConsentResponse {
		c := messages.NewConsentResponse()
		c.ScopesValuesConsented = []string{"openid", "read", "write"}
		return c
	}

	t.Run("no consent required succeeds", func(t *testing.T) {
		t.Parallel()
		req := consentRequest(t)
		req.Subject = localSubject(t, &authTime)
		consentService := common.NewMockConsentService()
		consentService.RequiresConsentResult = false
		g := buildGenerator(fixedClock(now), consentService, common.NewMockProfileService())

		resp := g.Handle(context.Background(), req, granted())

		if resp.Error != nil {
			t.Fatalf("Error = %v, want none", resp.Error)
		}
		if resp.IsLogin || resp.IsConsent || resp.IsRedirect() {
			t.Fatalf("response = %+v, want a plain success", resp)
		}
	})

	t.Run("prompt login still sends to login", func(t *testing.T) {
		t.Parallel()
		req := consentRequest(t)
		req.Subject = localSubject(t, &authTime)
		req.PromptModes = []string{wicket.PromptModesLogin}
		req.Raw = url.Values{wicket.AuthorizeRequestPrompt: {wicket.PromptModesLogin}}
		consentService := common.NewMockConsentService()
		consentService.RequiresConsentResult = false
		g := buildGenerator(fixedClock(now), consentService, common.NewMockProfileService())

		resp := g.Handle(context.Background(), req, granted())

		if resp.Error != nil {
			t.Fatalf("Error = %v, want none", resp.Error)
		}
		if !resp.IsLogin {
			t.Fatalf("response = %+v, want IsLogin", resp)
		}
	})
}
