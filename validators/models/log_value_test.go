// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"bytes"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const (
	logValueClientId          = "lvlog.log.value.client"
	logValueRawClientSecret   = "lvlog-raw-client-secret-sentinel"
	logValueRawIdTokenHint    = "lvlog-raw-id-token-hint-sentinel"
	logValueRawRequest        = "lvlog-raw-request-object-sentinel"
	logValueRawState          = "lvlog-raw-state-sentinel"
	logValueRawNonce          = "lvlog-raw-nonce-sentinel"
	logValueRawCodeChallenge  = "lvlog-raw-code-challenge-sentinel"
	logValueCredential        = "lvlog-parsed-credential-sentinel"
	logValueSecretProperty    = "lvlog-parsed-secret-property-sentinel"
	logValueClientSecret      = "lvlog-client-hashed-secret-sentinel"
	logValueNotificationToken = "lvlog-client-notification-token-sentinel"
	logValuePairwiseSalt      = "lvlog-client-pairwise-salt-sentinel"
	logValueClientProperty    = "lvlog-client-property-sentinel"
	logValueCodeVerifier      = "lvlog-code-verifier-sentinel"
	logValueCodeHandle        = "lvlog-authorization-code-handle-sentinel"
	logValueRefreshHandle     = "lvlog-refresh-token-handle-sentinel"
	logValueUserName          = "lvlog-user-name-sentinel"
	logValueSessionId         = "lvlog-session-id-sentinel"
	logValueRequestObject     = "lvlog-request-object-sentinel"
	logValueState             = "lvlog-state-sentinel"
	logValueNonce             = "lvlog-nonce-sentinel"
	logValueCodeChallenge     = "lvlog-code-challenge-sentinel"
	logValueRedirectUri       = "https://lvlog.example/cb"
)

var logValueSentinels = []string{
	logValueRawClientSecret, logValueRawIdTokenHint, logValueRawRequest, logValueRawState,
	logValueRawNonce, logValueRawCodeChallenge, logValueCredential, logValueSecretProperty,
	logValueClientSecret, logValueNotificationToken, logValuePairwiseSalt, logValueClientProperty,
	logValueCodeVerifier, logValueCodeHandle, logValueRefreshHandle, logValueUserName,
	logValueSessionId, logValueRequestObject, logValueState, logValueNonce, logValueCodeChallenge,
}

// logValueRequest returns a validated request with every credential bearing
// field filled with a sentinel.
func logValueRequest() *ValidatedRequest {
	secret := storage_models.NewSecret()
	secret.Value = logValueClientSecret

	client := storage_models.NewClient()
	client.ClientId = logValueClientId
	client.ClientSecrets = []*storage_models.Secret{secret}
	client.ClientNotificationToken = logValueNotificationToken
	client.PairWiseSubjectSalt = logValuePairwiseSalt
	client.Properties = map[string]string{"key": logValueClientProperty}

	raw := url.Values{}
	raw.Set("client_id", logValueClientId)
	raw.Set("client_secret", logValueRawClientSecret)
	raw.Set("id_token_hint", logValueRawIdTokenHint)
	raw.Set("request", logValueRawRequest)
	raw.Set("state", logValueRawState)
	raw.Set("nonce", logValueRawNonce)
	raw.Set("code_challenge", logValueRawCodeChallenge)

	request := NewValidatedRequest()
	request.Raw = raw
	request.SessionId = logValueSessionId
	request.SetClient(client, &models.ParsedSecret{
		Id:         logValueClientId,
		Credential: logValueCredential,
		Type:       wicket.ParsedSecretTypesSharedSecret,
		Properties: map[string]string{"key": logValueSecretProperty},
	}, "")
	return request
}

func dropLogValueTime(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 && attr.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return attr
}

// logAsValue writes value under the key "v" through a JSON handler. A
// LogValue that panics is recovered by log/slog itself.
func logAsValue(value any) string {
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: dropLogValueTime})).Info("m", slog.Any("v", value))
	return strings.TrimSpace(out.String())
}

// Each validated request model renders only its allowlisted fields, as a
// value and as a pointer, and a typed-nil pointer neither crashes the logger
// nor leaks anything.
func TestValidatedRequestLogValueRendersAllowlistOnly(t *testing.T) {
	t.Parallel()

	authorize := ValidatedAuthorizeRequest{
		ValidatedRequest: logValueRequest(),
		ResponseType:     "code",
		ResponseMode:     "query",
		RedirectUri:      logValueRedirectUri,
		RequestedScopes:  []string{"openid", "profile"},
		State:            logValueState,
		Nonce:            logValueNonce,
		CodeChallenge:    logValueCodeChallenge,
		RequestObject:    logValueRequestObject,
	}
	token := ValidatedTokenRequest{
		ValidatedRequest:        logValueRequest(),
		GrantType:               "authorization_code",
		RequestedScopes:         []string{"openid", "offline_access"},
		UserName:                logValueUserName,
		RefreshTokenHandle:      logValueRefreshHandle,
		AuthorizationCodeHandle: logValueCodeHandle,
		CodeVerifier:            logValueCodeVerifier,
	}
	endSession := ValidatedEndSessionRequest{
		ValidatedRequest: logValueRequest(),
		PostLogOutUri:    logValueRedirectUri,
		State:            logValueState,
	}
	device := ValidatedDeviceAuthorizationRequest{
		ValidatedRequest: logValueRequest(),
		RequestedScopes:  []string{"openid", "resource"},
	}
	base := *logValueRequest()

	cases := []struct {
		name       string
		value      any
		pointer    any
		typedNil   any
		wantRecord string
	}{
		{
			name:       "ValidatedRequest",
			value:      base,
			pointer:    &base,
			typedNil:   (*ValidatedRequest)(nil),
			wantRecord: `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `"}}`,
		},
		{
			name:       "ValidatedAuthorizeRequest",
			value:      authorize,
			pointer:    &authorize,
			typedNil:   (*ValidatedAuthorizeRequest)(nil),
			wantRecord: `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `","response_type":"code","response_mode":"query","redirect_uri":"` + logValueRedirectUri + `","scope":"openid profile"}}`,
		},
		{
			name:       "ValidatedTokenRequest",
			value:      token,
			pointer:    &token,
			typedNil:   (*ValidatedTokenRequest)(nil),
			wantRecord: `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `","grant_type":"authorization_code","scope":"openid offline_access"}}`,
		},
		{
			name:       "ValidatedEndSessionRequest",
			value:      endSession,
			pointer:    &endSession,
			typedNil:   (*ValidatedEndSessionRequest)(nil),
			wantRecord: `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `","has_post_logout_redirect_uri":true}}`,
		},
		{
			name:       "ValidatedDeviceAuthorizationRequest",
			value:      device,
			pointer:    &device,
			typedNil:   (*ValidatedDeviceAuthorizationRequest)(nil),
			wantRecord: `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `","scope":"openid resource"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for form, value := range map[string]any{"value": tc.value, "pointer": tc.pointer} {
				if got := logAsValue(value); got != tc.wantRecord {
					t.Errorf("%s record = %s, want %s", form, got, tc.wantRecord)
				}
			}

			for form, value := range map[string]any{"value": tc.value, "pointer": tc.pointer, "typed-nil": tc.typedNil} {
				got := logAsValue(value)
				for _, sentinel := range logValueSentinels {
					if strings.Contains(got, sentinel) {
						t.Errorf("%s record carries %q: %s", form, sentinel, got)
					}
				}
			}
		})
	}
}

// An outer request whose embedded ValidatedRequest is nil renders an empty
// client id instead of panicking.
func TestValidatedRequestLogValueToleratesNilEmbeddedRequest(t *testing.T) {
	t.Parallel()

	cases := []struct {
		value      any
		wantRecord string
	}{
		{ValidatedAuthorizeRequest{}, `{"level":"INFO","msg":"m","v":{"client_id":"","response_type":"","response_mode":"","redirect_uri":"","scope":""}}`},
		{ValidatedTokenRequest{}, `{"level":"INFO","msg":"m","v":{"client_id":"","grant_type":"","scope":""}}`},
		{ValidatedEndSessionRequest{}, `{"level":"INFO","msg":"m","v":{"client_id":"","has_post_logout_redirect_uri":false}}`},
		{ValidatedDeviceAuthorizationRequest{}, `{"level":"INFO","msg":"m","v":{"client_id":"","scope":""}}`},
	}
	for _, tc := range cases {
		if got := logAsValue(tc.value); got != tc.wantRecord {
			t.Errorf("record = %s, want %s", got, tc.wantRecord)
		}
	}
}

// The client id falls back to the resolved client when the request's own
// ClientId is unset.
func TestValidatedRequestLogValueFallsBackToClient(t *testing.T) {
	t.Parallel()

	request := logValueRequest()
	request.ClientId = ""
	want := `{"level":"INFO","msg":"m","v":{"client_id":"` + logValueClientId + `"}}`
	if got := logAsValue(request); got != want {
		t.Errorf("record = %s, want %s", got, want)
	}
}
