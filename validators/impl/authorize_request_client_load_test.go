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
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// clientLoadStore answers every client lookup with a fixed client and error.
type clientLoadStore struct {
	client *storage_models.Client
	err    error
}

func (s clientLoadStore) FindClientById(context.Context, string) (*storage_models.Client, error) {
	return s.client, s.err
}

func TestAuthorizeRequestValidatorLoadClientTriage(t *testing.T) {
	t.Parallel()

	const clientId = "client-load"
	const storeFailure = "client store connection refused: secret-dsn"
	tests := map[string]struct {
		store       clientLoadStore
		wantErr     error
		wantDesc    string
		wantMessage string
	}{
		"unknown client": {
			store:       clientLoadStore{err: storage.ErrNotFound},
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantDesc:    "Unknown client or client not enabled",
			wantMessage: "Unknown client or not enabled",
		},
		"wrapped not found": {
			store:       clientLoadStore{err: fmt.Errorf("lookup: %w", storage.ErrNotFound)},
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantDesc:    "Unknown client or client not enabled",
			wantMessage: "Unknown client or not enabled",
		},
		"nil client": {
			store:       clientLoadStore{},
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantDesc:    "Unknown client or client not enabled",
			wantMessage: "Unknown client or not enabled",
		},
		"disabled client": {
			store:       clientLoadStore{client: &storage_models.Client{ClientId: clientId, Enabled: false}},
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantDesc:    "Unknown client or client not enabled",
			wantMessage: "Unknown client or not enabled",
		},
		"invalid configuration": {
			store:       clientLoadStore{err: fmt.Errorf("decode client: %w", storage.ErrInvalidClientConfiguration)},
			wantErr:     wicket.AuthorizeErrorsUnauthorizedClient,
			wantDesc:    "Unknown client or client not enabled",
			wantMessage: "Unknown client or not enabled",
		},
		"store failure": {
			store:       clientLoadStore{err: errors.New(storeFailure)},
			wantErr:     wicket.AuthorizeErrorsServerError,
			wantDesc:    "",
			wantMessage: "Client store failed while loading client",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			v := &AuthorizeRequestValidator{
				logger:  logger,
				options: config_options.NewWicketOptions(),
				clients: tc.store,
			}
			request := &validators_models.ValidatedAuthorizeRequest{
				ValidatedRequest: &validators_models.ValidatedRequest{
					Raw: url.Values{wicket.AuthorizeRequestClientId: {clientId}},
				},
			}

			result := v.loadClient(context.Background(), request)
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("error = %v, want %v", result.Error, tc.wantErr)
			}
			if result.Description != tc.wantDesc {
				t.Fatalf("description = %q, want %q", result.Description, tc.wantDesc)
			}
			if strings.Contains(result.Description, storeFailure) || strings.Contains(result.Error.Error(), storeFailure) {
				t.Fatalf("result carries the store error: %v %q", result.Error, result.Description)
			}
			record := logs.String()
			level := "INFO"
			if errors.Is(tc.wantErr, wicket.AuthorizeErrorsServerError) {
				level = "ERROR"
			}
			if !strings.Contains(record, "level="+level+" ") || !strings.Contains(record, tc.wantMessage) ||
				!strings.Contains(record, "clientId="+clientId) {
				t.Fatalf("log = %q, want a record %q at %s for the client", record, tc.wantMessage, level)
			}
			// DW-614: the store error reaches the log as its Go type
			// under errorType, never its text.
			if tc.wantErr == wicket.AuthorizeErrorsServerError &&
				(!strings.Contains(record, "errorType=*errors.errorString") || strings.Contains(record, storeFailure)) {
				t.Fatalf("log = %q, want the redacted store error", record)
			}
		})
	}
}
