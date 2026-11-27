// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// erroringResourceValidator answers every resource validation with err.
type erroringResourceValidator struct{ err error }

func (v erroringResourceValidator) ValidateRequestedResources(context.Context, *validators_models.ResourceValidationRequest) (*validators_models.ResourceValidationResult, error) {
	return nil, v.err
}

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var logs bytes.Buffer
	return slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), &logs
}

func TestAuthorizeRequestValidatorResourceValidationErrorTriage(t *testing.T) {
	t.Parallel()

	const clientId = "codeclient"
	const storeFailure = "resource store connection refused: secret-dsn"
	const storeMessage = "Resource store failed while validating requested resources"
	tests := map[string]struct {
		err      error
		wantErr  error
		wantDesc string
		wantLog  bool
	}{
		"authorize invalid_target": {
			err:      wicket.AuthorizeErrorsInvalidTarget,
			wantErr:  wicket.AuthorizeErrorsInvalidTarget,
			wantDesc: "Invalid resource gap",
		},
		"wrapped authorize invalid_target": {
			err:      fmt.Errorf("%s: %w", storeFailure, wicket.AuthorizeErrorsInvalidTarget),
			wantErr:  wicket.AuthorizeErrorsInvalidTarget,
			wantDesc: "Invalid resource gap",
		},
		"wrapped token invalid_target": {
			err:      fmt.Errorf("%s: %w", storeFailure, wicket.TokenErrorsInvalidTarget),
			wantErr:  wicket.AuthorizeErrorsInvalidTarget,
			wantDesc: "Invalid resource gap",
		},
		"authorize invalid_scope": {
			err:      fmt.Errorf("%s: %w", storeFailure, wicket.AuthorizeErrorsInvalidScope),
			wantErr:  wicket.AuthorizeErrorsInvalidScope,
			wantDesc: "Invalid scope",
		},
		"token invalid_scope": {
			err:      wicket.TokenErrorsInvalidScope,
			wantErr:  wicket.AuthorizeErrorsInvalidScope,
			wantDesc: "Invalid scope",
		},
		"store failure": {
			err:      errors.New(storeFailure),
			wantErr:  wicket.AuthorizeErrorsServerError,
			wantDesc: "",
			wantLog:  true,
		},
		"wrapped unrelated sentinel": {
			err:      fmt.Errorf("%s: %w", storeFailure, wicket.AuthorizeErrorsInvalidRequest),
			wantErr:  wicket.AuthorizeErrorsServerError,
			wantDesc: "",
			wantLog:  true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator, _ := newPushedTestValidator(t, nil)
			logger, logs := captureLogger()
			validator.logger = logger
			validator.resourceValidator = erroringResourceValidator{err: tc.err}

			result := validator.Validate(context.Background(), pushedCodeParameters(), nil, validators.AuthorizeRequestPhaseEntry)
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("error = %v, want %v", result.Error, tc.wantErr)
			}
			if result.Description != tc.wantDesc {
				t.Fatalf("description = %q, want %q", result.Description, tc.wantDesc)
			}
			if strings.Contains(result.Description, storeFailure) || strings.Contains(result.Error.Error(), storeFailure) {
				t.Fatalf("result carries the error text: %v %q", result.Error, result.Description)
			}
			record := logs.String()
			if !tc.wantLog {
				if strings.Contains(record, "level=ERROR") {
					t.Fatalf("log = %q, want no error record", record)
				}
				return
			}
			if !strings.Contains(record, "level=ERROR") || !strings.Contains(record, storeMessage) ||
				!strings.Contains(record, "clientId="+clientId) || !strings.Contains(record, "errorType=") ||
				strings.Contains(record, storeFailure) {
				// DW-614: the record names the error's Go type, never its text.
				t.Fatalf("log = %q, want an error record with the store error type for the client", record)
			}
		})
	}
}

func TestPushedStageLogsStoreFailure(t *testing.T) {
	t.Parallel()

	const storeFailure = "pushed store connection refused: secret-dsn"
	const storeMessage = "Pushed authorization request store failed while resolving request_uri"
	tests := map[string]struct {
		resolver   *fakePushedResolver
		requestURI string
		wantErr    error
		wantLog    bool
		wantType   string
	}{
		"redacted store failure": {
			resolver:   &fakePushedResolver{err: fmt.Errorf("pushedauth: %w", storeerr.Wrap("read pushed authorization request", errors.New(storeFailure)))},
			requestURI: pushedTestURI,
			wantErr:    wicket.AuthorizeErrorsServerError,
			wantLog:    true,
			wantType:   "*errors.errorString",
		},
		"store failure": {
			resolver:   &fakePushedResolver{err: fmt.Errorf("pushedauth: read pushed authorization request: %w", errors.New(storeFailure))},
			requestURI: pushedTestURI,
			wantErr:    wicket.AuthorizeErrorsServerError,
			wantLog:    true,
		},
		"invalid request_uri": {
			resolver:   &fakePushedResolver{requestURI: pushedTestURI, parameters: pushedCodeParameters()},
			requestURI: pushedTestURI + "x",
			wantErr:    wicket.AuthorizeErrorsInvalidRequestUri,
		},
		"wrapped invalid request_uri": {
			resolver:   &fakePushedResolver{err: fmt.Errorf("%s: %w", storeFailure, pushedauth.ErrRequestUriInvalid)},
			requestURI: pushedTestURI,
			wantErr:    wicket.AuthorizeErrorsInvalidRequestUri,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator, _ := newPushedTestValidator(t, nil)
			logger, logs := captureLogger()
			validator.SetPushedAuthorization(NewAuthorizeRequestPushedStage(tc.resolver, logger))

			values := url.Values{
				wicket.AuthorizeRequestClientId:   {"codeclient"},
				wicket.AuthorizeRequestRequestUri: {tc.requestURI},
			}
			result := validator.Validate(context.Background(), values, nil, validators.AuthorizeRequestPhaseEntry)
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("error = %v, want %v", result.Error, tc.wantErr)
			}
			if result.Description != "" {
				t.Fatalf("description = %q, want empty", result.Description)
			}
			record := logs.String()
			if !tc.wantLog {
				if record != "" {
					t.Fatalf("log = %q, want no stage record", record)
				}
				return
			}
			if tc.wantType != "" {
				// DW-614: a redacted store error is logged by its type only.
				assertErrorTypeLogged(t, record, storeMessage, tc.wantType)
				if strings.Contains(record, storeFailure) || !strings.Contains(record, "clientId=codeclient") {
					t.Fatalf("log = %q, want the client and no store error text", record)
				}
				return
			}
			if !strings.Contains(record, "level=ERROR") || !strings.Contains(record, storeMessage) ||
				!strings.Contains(record, "clientId=codeclient") || !strings.Contains(record, storeFailure) {
				t.Fatalf("log = %q, want an error record with the store error for the client", record)
			}
			if strings.Contains(record, tc.requestURI) {
				t.Fatalf("log = %q carries the request_uri", record)
			}
		})
	}
}

func TestNewAuthorizeRequestPushedStageNilLoggerDiscards(t *testing.T) {
	t.Parallel()
	validator, _ := newPushedTestValidator(t, nil)
	validator.SetPushedAuthorization(NewAuthorizeRequestPushedStage(&fakePushedResolver{err: errors.New("boom")}, nil))
	values := url.Values{
		wicket.AuthorizeRequestClientId:   {"codeclient"},
		wicket.AuthorizeRequestRequestUri: {pushedTestURI},
	}
	result := validator.Validate(context.Background(), values, nil, validators.AuthorizeRequestPhaseEntry)
	if !errors.Is(result.Error, wicket.AuthorizeErrorsServerError) {
		t.Fatalf("error = %v, want %v", result.Error, wicket.AuthorizeErrorsServerError)
	}
}
