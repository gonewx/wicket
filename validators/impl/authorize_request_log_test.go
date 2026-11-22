// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_mock "github.com/gonewx/wicket/validators/mock"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// logCaptureFormats are the two handlers of log/slog. They write a value
// handed over as a whole differently, so each is checked on its own.
var logCaptureFormats = []struct {
	name       string
	newHandler func(io.Writer, *slog.HandlerOptions) slog.Handler
}{
	{
		name: "json",
		newHandler: func(w io.Writer, opts *slog.HandlerOptions) slog.Handler {
			return slog.NewJSONHandler(w, opts)
		},
	},
	{
		name: "text",
		newHandler: func(w io.Writer, opts *slog.HandlerOptions) slog.Handler {
			return slog.NewTextHandler(w, opts)
		},
	},
}

// newCaptureLogger returns a debug-level logger writing time-less records to
// logs through the given handler.
func newCaptureLogger(newHandler func(io.Writer, *slog.HandlerOptions) slog.Handler, logs *bytes.Buffer) *slog.Logger {
	return slog.New(newHandler(logs, &slog.HandlerOptions{
		Level:       slog.LevelDebug,
		ReplaceAttr: dropLogTime,
	}))
}

// renderLogRecord writes the record a log call with exactly the given level,
// message and attributes produces through the given handler. Comparing a
// captured record with it verbatim pins both the key set and the values.
func renderLogRecord(newHandler func(io.Writer, *slog.HandlerOptions) slog.Handler, level slog.Level, message string, attrs ...slog.Attr) string {
	var out bytes.Buffer
	newCaptureLogger(newHandler, &out).LogAttrs(context.Background(), level, message, attrs...)
	return strings.TrimSpace(out.String())
}

// capturedRecords returns the captured lines that carry message.
func capturedRecords(logs *bytes.Buffer, message string) []string {
	var records []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if strings.Contains(line, message) {
			records = append(records, line)
		}
	}
	return records
}

const (
	authzLogClientId     = "azlog.authz.log.client"
	authzLogUnknownId    = "azlog.authz.log.unknown"
	authzLogClientName   = "Azlog Authz Log Client Name"
	authzLogRedirectUri  = "https://azlog-authz.example/cb"
	authzLogWrongUri     = "https://azlog-authz.example/not-registered"
	authzLogClientSecret = "azlog-authz-client-secret-sentinel"
	authzLogState        = "azlog-authz-state-sentinel"
	authzLogNonce        = "azlog-authz-nonce-sentinel"
	authzLogChallenge    = "azlog-authz-code-challenge-sentinel-0123456789abcdef"
	authzLogRequestJwt   = "eyJhbGciOiJub25lIn0.ZHczMC1hdXRoei1yZXF1ZXN0LW9iamVjdC1zZW50aW5lbA."
	authzLogResultErr    = "rolog host result error text"
	authzLogReturnedErr  = "rolog host returned error text"
)

// stubJwtRequestValidator answers every request object validation with a
// fixed result and error, as a host supplied validator may.
type stubJwtRequestValidator struct {
	result *validators_models.JwtRequestValidationResult
	err    error
}

func (v *stubJwtRequestValidator) Validate(*validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	return v.result, v.err
}

var _ validators.JwtRequestValidator = (*stubJwtRequestValidator)(nil)

// authzLogPayload builds a successful request object validation result
// carrying the given claims.
func authzLogPayload(claimValues map[string]string) *validators_models.JwtRequestValidationResult {
	result := validators_models.NewJwtRequestValidationResult()
	for claimType, value := range claimValues {
		result.Payload = append(result.Payload, claimspkg.NewClaim(
			claimspkg.WithClaimType(claimType),
			claimspkg.WithClaimValue(value),
		))
	}
	return result
}

// authzLogClient returns a code flow client holding a hashed secret, together
// with that hashed value.
func authzLogClient() (*storage_models.Client, string) {
	hashedSecret := utils.Sha256(authzLogClientSecret)

	secret := storage_models.NewSecret()
	secret.Value = hashedSecret

	client := storage_models.NewClient()
	client.ClientId = authzLogClientId
	client.ClientName = authzLogClientName
	client.ClientSecrets = []*storage_models.Secret{secret}
	client.RedirectUris = []string{authzLogRedirectUri}
	client.RequirePkce = false
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesCode); err != nil {
		panic(err)
	}
	client.AllowedScopes = []string{"openid", "profile"}
	return client, hashedSecret
}

// The authorize request validator refuses a request object a host supplied
// JWT validator rejects without dereferencing what that validator did not
// return, and every logged refusal names the client by id only.
func TestAuthorizeRequestValidatorLogCarriesNoRequestOrClient(t *testing.T) {
	t.Parallel()

	tooLongClientId := strings.Repeat("c", config_options.NewWicketOptions().InputLengthRestrictions.ClientId+1)

	cases := []struct {
		name        string
		clientId    string
		redirectUri string
		withRequest bool
		jwt         *stubJwtRequestValidator
		wantErr     error
		wantLevel   slog.Level
		wantMessage string
		wantAttrs   []slog.Attr
	}{
		{
			name:        "host result carries an error",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt: &stubJwtRequestValidator{result: func() *validators_models.JwtRequestValidationResult {
				result := validators_models.NewJwtRequestValidationResult()
				result.Error = errors.New(authzLogResultErr)
				return result
			}()},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "request JWT validation failure",
			wantAttrs:   []slog.Attr{slog.String("err", authzLogResultErr)},
		},
		{
			name:        "host returns neither result nor error",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt:         &stubJwtRequestValidator{},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "request JWT validation failure",
			wantAttrs:   []slog.Attr{slog.String("err", "no validation result")},
		},
		{
			name:        "host result without embedded validation result",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt:         &stubJwtRequestValidator{result: &validators_models.JwtRequestValidationResult{}},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "request JWT validation failure",
			wantAttrs:   []slog.Attr{slog.String("err", "no validation result")},
		},
		{
			name:        "validator returns an error",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt:         &stubJwtRequestValidator{err: errors.New(authzLogReturnedErr)},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "request JWT validation failure",
			wantAttrs:   []slog.Attr{slog.String("err", authzLogReturnedErr)},
		},
		{
			name:        "validator returns both an error and a result error",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt: &stubJwtRequestValidator{
				result: func() *validators_models.JwtRequestValidationResult {
					result := validators_models.NewJwtRequestValidationResult()
					result.Error = errors.New(authzLogResultErr)
					return result
				}(),
				err: errors.New(authzLogReturnedErr),
			},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "request JWT validation failure",
			wantAttrs:   []slog.Attr{slog.String("err", authzLogReturnedErr)},
		},
		{
			name:        "client_id missing",
			wantErr:     wicket.AuthorizeErrorsInvalidRequest,
			wantLevel:   slog.LevelError,
			wantMessage: "client_id is missing or too long",
			wantAttrs:   []slog.Attr{slog.Int("clientIdLength", 0)},
		},
		{
			name:        "client_id too long",
			clientId:    tooLongClientId,
			wantErr:     wicket.AuthorizeErrorsInvalidRequest,
			wantLevel:   slog.LevelError,
			wantMessage: "client_id is missing or too long",
			wantAttrs:   []slog.Attr{slog.Int("clientIdLength", len(tooLongClientId))},
		},
		{
			name:        "unknown client",
			clientId:    authzLogUnknownId,
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantLevel:   slog.LevelError,
			wantMessage: "Unknown client or not enabled",
			wantAttrs:   []slog.Attr{slog.String("clientId", authzLogUnknownId)},
		},
		{
			name:        "payload response_type differs",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt: &stubJwtRequestValidator{result: authzLogPayload(map[string]string{
				wicket.AuthorizeRequestResponseType: wicket.ResponseTypesIdToken,
				wicket.AuthorizeRequestClientId:     authzLogClientId,
			})},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "response_type in JWT payload does not match response_type in request",
			wantAttrs:   []slog.Attr{slog.String("clientId", authzLogClientId)},
		},
		{
			name:        "payload client_id differs",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt: &stubJwtRequestValidator{result: authzLogPayload(map[string]string{
				wicket.AuthorizeRequestClientId: authzLogUnknownId,
			})},
			wantErr:     wicket.AuthorizeErrorsInvalidRequest,
			wantLevel:   slog.LevelError,
			wantMessage: "client_id in JWT payload does not match client_id in request",
			wantAttrs:   []slog.Attr{slog.String("clientId", authzLogClientId)},
		},
		{
			name:        "payload client_id missing",
			clientId:    authzLogClientId,
			withRequest: true,
			jwt:         &stubJwtRequestValidator{result: authzLogPayload(nil)},
			wantErr:     wicket.AuthorizeErrorsInvalidRequestObject,
			wantLevel:   slog.LevelError,
			wantMessage: "client_id is missing in JWT payload",
			wantAttrs:   []slog.Attr{slog.String("clientId", authzLogClientId)},
		},
		{
			name:        "redirect_uri not registered",
			clientId:    authzLogClientId,
			redirectUri: authzLogWrongUri,
			wantErr:     wicket.AuthorizeErrorsInvalidRequest,
			wantLevel:   slog.LevelDebug,
			wantMessage: "redirect_uri is not valid",
			wantAttrs: []slog.Attr{
				slog.String("redirect_uri", authzLogWrongUri),
				slog.String("clientId", authzLogClientId),
			},
		},
	}

	for _, format := range logCaptureFormats {
		for _, tc := range cases {
			t.Run(format.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				var logs bytes.Buffer
				logger := newCaptureLogger(format.newHandler, &logs)

				options := config_options.NewWicketOptions()
				client, hashedSecret := authzLogClient()
				clientStore, err := memory.NewMemoryClientStore([]*storage_models.Client{client})
				if err != nil {
					t.Fatalf("client store: %v", err)
				}
				scopes := &validators_mock.TestScopes{}
				resourceStore, err := memory.NewMemoryResourcesStore(scopes.GetIdentity(), scopes.GetApis(), scopes.GetScopes())
				if err != nil {
					t.Fatalf("resource store: %v", err)
				}

				var jwtRequestValidator validators.JwtRequestValidator
				if tc.jwt != nil {
					jwtRequestValidator = tc.jwt
				}
				validator := NewAuthorizeRequestValidator(
					logger,
					options,
					services_impl.NewIssuerNameService(options),
					clientStore,
					nil,
					jwtRequestValidator,
					NewStrictRedirectUriValidator(),
					NewResourceValidator(resourceStore, NewScopeParser(), logger),
					nil,
					NewCustomAuthorizeRequestValidator(),
				)

				redirectUri := tc.redirectUri
				if redirectUri == "" {
					redirectUri = authzLogRedirectUri
				}
				parameters := url.Values{}
				if tc.clientId != "" {
					parameters.Set(wicket.AuthorizeRequestClientId, tc.clientId)
				}
				parameters.Set(wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode)
				parameters.Set(wicket.AuthorizeRequestRedirectUri, redirectUri)
				parameters.Set(wicket.AuthorizeRequestScope, "openid")
				parameters.Set(wicket.AuthorizeRequestState, authzLogState)
				parameters.Set(wicket.AuthorizeRequestNonce, authzLogNonce)
				parameters.Set(wicket.AuthorizeRequestCodeChallenge, authzLogChallenge)
				parameters.Set("client_secret", authzLogClientSecret)
				if tc.withRequest {
					parameters.Set(wicket.AuthorizeRequestRequest, authzLogRequestJwt)
				}

				result := validator.Validate(context.Background(), parameters, nil, validators.AuthorizeRequestPhaseEntry)
				if result.Error != tc.wantErr {
					t.Fatalf("result error = %v (%s), want %v", result.Error, result.Description, tc.wantErr)
				}

				records := capturedRecords(&logs, tc.wantMessage)
				if len(records) != 1 {
					t.Fatalf("records of %q = %d, want 1: %s", tc.wantMessage, len(records), logs.String())
				}
				if want := renderLogRecord(format.newHandler, tc.wantLevel, tc.wantMessage, tc.wantAttrs...); records[0] != want {
					t.Errorf("record = %s, want %s", records[0], want)
				}

				for _, fragment := range []string{
					authzLogRequestJwt,
					authzLogClientSecret,
					hashedSecret,
					authzLogClientName,
					authzLogState,
					authzLogNonce,
					authzLogChallenge,
				} {
					if strings.Contains(logs.String(), fragment) {
						t.Errorf("log carries %q: %s", fragment, logs.String())
					}
				}
			})
		}
	}
}
