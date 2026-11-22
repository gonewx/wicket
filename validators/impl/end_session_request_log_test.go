// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	optmock "github.com/gonewx/wicket/config/options/mock"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	svcmock "github.com/gonewx/wicket/services/mock"
	storagemock "github.com/gonewx/wicket/storage/mock"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators/mock"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	endSessionLogClientId     = "eslog.endsession.log.client"
	endSessionLogClientName   = "Eslog End Session Log Client Name"
	endSessionLogClientSecret = "eslog-endsession-client-secret-sentinel"
	endSessionLogIdTokenHint  = "eyJhbGciOiJSUzI1NiJ9.ZHcyNi1pZC10b2tlbi1oaW50LXNlbnRpbmVs.c2ln"
	endSessionLogSessionId    = "eslog-endsession-sid-sentinel"
	endSessionLogState        = "eslog-endsession-state-sentinel"
	endSessionLogRedirectUri  = "https://eslog-endsession.example/signed-out"
	endSessionLogSubject      = "eslog-endsession-alice"
)

// The end session request validator names the client by id and says whether a
// post-logout redirect URI was accepted; it no longer writes the request with
// its id_token_hint, session id or the client behind it.
func TestEndSessionRequestValidatorLogCarriesNoRequest(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name            string
		withIdTokenHint bool
		tokenSubject    string
		withRedirectUri bool
		longUiLocales   bool
		requireAuthUser bool
		anonymous       bool
		wantFailed      bool
		wantLevel       slog.Level
		wantMessage     string
		wantAttrs       []slog.Attr
	}{
		{
			name:            "ui locale too long",
			withIdTokenHint: true,
			tokenSubject:    endSessionLogSubject,
			withRedirectUri: true,
			longUiLocales:   true,
			wantLevel:       slog.LevelWarn,
			wantMessage:     "UI locale too long. It will be ignored.",
			wantAttrs: []slog.Attr{
				slog.String("clientId", endSessionLogClientId),
				slog.Bool("hasPostLogoutRedirectUri", true),
			},
		},
		{
			name:            "success with id_token_hint",
			withIdTokenHint: true,
			tokenSubject:    endSessionLogSubject,
			withRedirectUri: true,
			wantLevel:       slog.LevelInfo,
			wantMessage:     "End session request validation success",
			wantAttrs: []slog.Attr{
				slog.String("clientId", endSessionLogClientId),
				slog.Bool("hasPostLogoutRedirectUri", true),
			},
		},
		{
			name:        "success without id_token_hint",
			wantLevel:   slog.LevelInfo,
			wantMessage: "End session request validation success",
			wantAttrs: []slog.Attr{
				slog.String("clientId", ""),
				slog.Bool("hasPostLogoutRedirectUri", false),
			},
		},
		{
			name:            "subject differs from identity token",
			withIdTokenHint: true,
			tokenSubject:    "eslog-endsession-mallory",
			withRedirectUri: true,
			wantFailed:      true,
			wantLevel:       slog.LevelInfo,
			wantMessage:     "End session request validation failed: Current user does not match identity token",
			wantAttrs: []slog.Attr{
				slog.String("clientId", endSessionLogClientId),
				slog.Bool("hasPostLogoutRedirectUri", false),
			},
		},
		{
			name:            "anonymous user when authentication is required",
			withIdTokenHint: true,
			requireAuthUser: true,
			anonymous:       true,
			wantFailed:      true,
			wantLevel:       slog.LevelInfo,
			wantMessage:     "End session request validation failed: User is anonymous. Ignoring end session parameters",
		},
	}

	for _, format := range logCaptureFormats {
		for _, tc := range cases {
			t.Run(format.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				var logs bytes.Buffer
				logger := newCaptureLogger(format.newHandler, &logs)

				options := optmock.NewTestWicketOptions().Create()
				options.Authentication.RequireAuthenticatedUserForSignOutMessage = tc.requireAuthUser

				hashedSecret := utils.Sha256(endSessionLogClientSecret)
				secret := storage_models.NewSecret()
				secret.Value = hashedSecret
				client := storage_models.NewClient()
				client.ClientId = endSessionLogClientId
				client.ClientName = endSessionLogClientName
				client.ClientSecrets = []*storage_models.Secret{secret}

				tokenValidator := mock.NewStubTokenValidator()
				tokenValidator.IdentityTokenValidationResult = &validators_models.TokenValidationResult{
					Claims: []*claims.Claim{
						claims.NewClaim(
							claims.WithClaimType(wicket.JwtClaimTypesSubject),
							claims.WithClaimValue(tc.tokenSubject),
						),
					},
					Client: client,
				}
				uriValidator := mock.NewStubRedirectUriValidator()
				uriValidator.SetIsPostLogoutRedirectUriValid(true)
				userSession := svcmock.NewMockUserSession()
				userSession.SessionId = endSessionLogSessionId
				userSession.Clients = []string{endSessionLogClientId}

				validator := NewEndSessionRequestValidator(
					logger,
					options,
					tokenValidator,
					uriValidator,
					userSession,
					svcmock.NewMockLogoutNotificationService(),
					storagemock.NewMockMessageStore[contexts.LogoutNotificationContext](),
				)

				user, err := models.NewLocalUser(models.WithLocalUserSubjectId(endSessionLogSubject)).CreatePrincipal()
				if err != nil {
					t.Fatalf("principal: %v", err)
				}
				if extensions.GetSubjectIdFromPrincipal(user) != endSessionLogSubject {
					t.Fatalf("principal subject = %q", extensions.GetSubjectIdFromPrincipal(user))
				}
				if tc.anonymous {
					user = claims.NewClaimsPrincipal()
				}

				parameters := url.Values{}
				if tc.withIdTokenHint {
					parameters.Set(wicket.EndSessionRequestIdTokenHint, endSessionLogIdTokenHint)
				}
				if tc.withRedirectUri {
					parameters.Set(wicket.EndSessionRequestPostLogoutRedirectUri, endSessionLogRedirectUri)
				}
				parameters.Set(wicket.EndSessionRequestState, endSessionLogState)
				if tc.longUiLocales {
					parameters.Set(wicket.EndSessionRequestUiLocales, strings.Repeat("l", options.InputLengthRestrictions.UiLocale+1))
				}

				result, err := validator.Validate(context.Background(), parameters, user)
				if err != nil {
					t.Fatalf("validate: %v", err)
				}
				if failed := result.Error != nil; failed != tc.wantFailed {
					t.Fatalf("result error = %v, want failed %v", result.Error, tc.wantFailed)
				}

				records := capturedRecords(&logs, tc.wantMessage)
				if len(records) != 1 {
					t.Fatalf("records of %q = %d, want 1: %s", tc.wantMessage, len(records), logs.String())
				}
				if want := renderLogRecord(format.newHandler, tc.wantLevel, tc.wantMessage, tc.wantAttrs...); records[0] != want {
					t.Errorf("record = %s, want %s", records[0], want)
				}

				for _, fragment := range []string{
					endSessionLogIdTokenHint,
					endSessionLogSessionId,
					endSessionLogState,
					endSessionLogRedirectUri,
					endSessionLogClientName,
					hashedSecret,
				} {
					if strings.Contains(logs.String(), fragment) {
						t.Errorf("log carries %q: %s", fragment, logs.String())
					}
				}
			})
		}
	}
}
