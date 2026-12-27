// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// cibaPrincipal returns a principal with one identity per list of sub values.
func cibaPrincipal(identities ...[]any) *claims.ClaimsPrincipal {
	principal := &claims.ClaimsPrincipal{}
	for _, subjects := range identities {
		list := []*claims.Claim{claims.NewClaim(claims.WithClaimType("name"), claims.WithClaimValue("Alice"))}
		for _, subject := range subjects {
			list = append(list, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subject)))
		}
		principal.Identities = append(principal.Identities, claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list)))
	}
	return principal
}

// redeemBackchannelRequest stores state, redeems it with the given resource at
// a host whose users profile knows, and returns the result, the log and the
// record as it is stored afterwards.
func redeemBackchannelRequest(t *testing.T, profile *lookupProfileService, state *storage_models.BackchannelAuthenticationRequest, resource string) (*validators_models.TokenRequestValidationResult, string, *storage_models.BackchannelAuthenticationRequest) {
	t.Helper()
	ctx := newResourceTokenValidatorContext(t)
	var logs bytes.Buffer
	ctx.validator.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx.validator.Profile = profile
	state.RequestId = "req-secret"
	state.ClientId = ctx.client.ClientId
	state.SubjectId = "alice@example.com"
	state.RequestedScopes = []string{"orders.read"}
	if state.ExpirationTime.IsZero() {
		state.ExpirationTime = ctx.clock.now.Add(time.Minute)
	}
	if err := ctx.backchannelRequests.StoreBackchannelAuthenticationRequest(context.Background(), state.RequestId, state); err != nil {
		t.Fatalf("store CIBA request: %v", err)
	}
	parameters := url.Values{
		wicket.TokenRequestGrantType:               {wicket.GrantTypeBackchannelAuthentication},
		wicket.TokenRequestAuthenticationRequestId: {state.RequestId},
	}
	if resource != "" {
		parameters.Set(wicket.TokenRequestResource, resource)
	}
	result, err := ctx.validator.ValidateRequest(context.Background(), parameters, &validators_models.ClientSecretValidationResult{Client: ctx.client})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if profile.last != nil && (profile.last.Subject != state.Subject || profile.last.Client != ctx.client) {
		t.Errorf("IsActive was asked about %v for client %v, want the principal of the request and its client", profile.last.Subject, profile.last.Client)
	}
	stored, err := ctx.backchannelRequests.FindBackchannelAuthenticationRequest(context.Background(), state.RequestId)
	if err != nil {
		t.Fatalf("find CIBA request: %v", err)
	}
	return result, logs.String(), stored
}

func TestBackchannelRedemptionAsksWhetherTheUserIsActive(t *testing.T) {
	t.Parallel()

	askedAboutAlice := []userActiveQuestion{{subject: "alice", caller: "BackchannelAuthenticationValidation"}}
	disabled := func() *lookupProfileService {
		return &lookupProfileService{active: map[string]bool{"alice": false}, unknown: true}
	}

	for name, test := range map[string]struct {
		profile   *lookupProfileService
		subject   *claims.ClaimsPrincipal
		resource  string
		wantErr   error
		wantAsked []userActiveQuestion
		wantLog   string
	}{
		"active user": {
			profile:   &lookupProfileService{active: map[string]bool{"alice": true}, unknown: false},
			subject:   cibaPrincipal([]any{"alice"}),
			wantAsked: askedAboutAlice,
		},
		"disabled user": {
			profile:   disabled(),
			subject:   cibaPrincipal([]any{"alice"}),
			wantErr:   wicket.TokenErrorsInvalidGrant,
			wantAsked: askedAboutAlice,
			wantLog:   `level=INFO msg="User has been disabled" subjectId=alice`,
		},
		"disabled user named by the second identity": {
			profile:   disabled(),
			subject:   cibaPrincipal(nil, []any{"alice"}),
			wantErr:   wicket.TokenErrorsInvalidGrant,
			wantAsked: askedAboutAlice,
			wantLog:   `level=INFO msg="User has been disabled" subjectId=alice`,
		},
		// The user is judged before the resource, which would otherwise be
		// answered with invalid_target.
		"disabled user asking for a resource that was not granted": {
			profile:   disabled(),
			subject:   cibaPrincipal([]any{"alice"}),
			resource:  resourceOrders,
			wantErr:   wicket.TokenErrorsInvalidGrant,
			wantAsked: askedAboutAlice,
			wantLog:   `level=INFO msg="User has been disabled" subjectId=alice`,
		},
		"no principal": {
			profile: &lookupProfileService{unknown: true},
			wantErr: wicket.TokenErrorsInvalidGrant,
			wantLog: `level=WARN msg="Backchannel authentication request names no user" clientId=client`,
		},
		"principal without a sub": {
			profile: &lookupProfileService{unknown: true},
			subject: cibaPrincipal(nil),
			wantErr: wicket.TokenErrorsInvalidGrant,
			wantLog: `level=WARN msg="Backchannel authentication request names no user" clientId=client`,
		},
		"sub that is not a string": {
			profile: &lookupProfileService{unknown: true},
			subject: cibaPrincipal([]any{7}),
			wantErr: wicket.TokenErrorsInvalidGrant,
			wantLog: `level=WARN msg="Backchannel authentication request names no user" clientId=client`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result, log, stored := redeemBackchannelRequest(t, test.profile, &storage_models.BackchannelAuthenticationRequest{
				Status:  storage_models.BackchannelAuthenticationRequestStatusApproved,
				Subject: test.subject,
			}, test.resource)

			if !reflect.DeepEqual(test.profile.asked, test.wantAsked) {
				t.Errorf("IsActive was asked %+v, want %+v", test.profile.asked, test.wantAsked)
			}
			if !errors.Is(result.Error, test.wantErr) || test.wantErr == nil && result.Error != nil {
				t.Errorf("result error = %v, want %v", result.Error, test.wantErr)
			}
			if result.Description != "" {
				t.Errorf("description = %q, want none", result.Description)
			}
			// A refusal spends nothing: the request can be redeemed once the
			// user is active again.
			if stored.Status != storage_models.BackchannelAuthenticationRequestStatusApproved || stored.Version != 1 {
				t.Errorf("stored request has status %q and version %d, want approved and 1", stored.Status, stored.Version)
			}
			if test.wantLog == "" {
				if strings.Contains(log, "User has been disabled") || strings.Contains(log, "names no user") {
					t.Errorf("log = %q, want no refusal", log)
				}
				return
			}
			var lines []string
			for line := range strings.Lines(log) {
				if strings.Contains(line, "User has been disabled") || strings.Contains(line, "names no user") {
					lines = append(lines, strings.TrimSpace(line))
				}
			}
			if len(lines) != 1 || !strings.HasSuffix(lines[0], test.wantLog) {
				t.Errorf("refusals = %q, want one line ending in %q", lines, test.wantLog)
			}
			if strings.Contains(log, "req-secret") || strings.Contains(log, "alice@example.com") {
				t.Errorf("log repeats the auth_req_id or the login hint: %q", log)
			}
		})
	}
}

// A request that cannot be redeemed is answered as before, without asking
// whether its user is active.
func TestBackchannelPollDoesNotAskWhetherTheUserIsActive(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		status  storage_models.BackchannelAuthenticationRequestStatus
		expired bool
		wantErr error
	}{
		"pending":  {status: storage_models.BackchannelAuthenticationRequestStatusPending, wantErr: wicket.TokenErrorsAuthorizationPending},
		"denied":   {status: storage_models.BackchannelAuthenticationRequestStatusDenied, wantErr: wicket.TokenErrorsAccessDenied},
		"consumed": {status: storage_models.BackchannelAuthenticationRequestStatusConsumed, wantErr: wicket.TokenErrorsInvalidGrant},
		"expired":  {status: storage_models.BackchannelAuthenticationRequestStatusApproved, expired: true, wantErr: wicket.TokenErrorsExpiredToken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			profile := &lookupProfileService{active: map[string]bool{"alice": false}}
			state := &storage_models.BackchannelAuthenticationRequest{Status: test.status, Subject: cibaPrincipal([]any{"alice"})}
			if test.expired {
				state.ExpirationTime = time.Date(2026, 7, 8, 8, 0, 0, 0, time.UTC)
			}

			result, _, _ := redeemBackchannelRequest(t, profile, state, "")

			if !errors.Is(result.Error, test.wantErr) {
				t.Errorf("result error = %v, want %v", result.Error, test.wantErr)
			}
			if len(profile.asked) != 0 {
				t.Errorf("IsActive was asked %+v, want no question", profile.asked)
			}
		})
	}
}
