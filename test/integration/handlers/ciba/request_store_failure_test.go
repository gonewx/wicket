// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// requestStoreFailureText is the error text of an injected backchannel
// authentication request store failure; no response may carry it, the server
// log must.
const requestStoreFailureText = "backchannel request store unreachable: injected-ciba-store-detail"

const requestStoreFailureLog = "Backchannel authentication request store failed"

// storeWriteFailingRequestStore is a backchannel authentication request
// store whose writes all fail.
type storeWriteFailingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
}

func (storeWriteFailingRequestStore) StoreBackchannelAuthenticationRequest(context.Context, string, *storage_models.BackchannelAuthenticationRequest) error {
	return errors.New(requestStoreFailureText)
}

// failingStoreWriteRouter routes the backchannel authentication endpoint to
// a handler over the request scope's services, with a request validator over
// a failing backchannel authentication request store.
type failingStoreWriteRouter struct{}

func (failingStoreWriteRouter) Find(r *http.Request) (hosting.EndpointHandler, error) {
	if r.URL.Path != integration_common.BackchannelAuthenticationEndpoint {
		return nil, nil
	}
	scope := hosting.ScopeFrom(r.Context())
	validator := validators_impl.NewBackchannelAuthenticationRequestValidator(
		godi.GetRequired[*config_options.WicketOptions](scope),
		storeWriteFailingRequestStore{BackchannelAuthenticationRequestStore: godi.GetRequired[storage.BackchannelAuthenticationRequestStore](scope)},
		godi.GetRequired[validators.ResourceValidator](scope),
		godi.GetRequired[validators.BackchannelAuthenticationUserValidator](scope),
		godi.GetRequired[services.BackchannelAuthenticationNotificationService](scope),
		godi.GetRequired[services.SystemClock](scope),
		godi.GetRequired[*slog.Logger](scope),
	)
	return handlers.NewBackchannelAuthenticationHandler(godi.GetRequired[validators.ClientSecretValidator](scope), validator), nil
}

// A failure to store the backchannel authentication request is answered with
// the fixed 500 of the hosting middleware, not as a 400 carrying its text.
func TestBackchannelAuthenticationRequestStoreFailureIsServerError(t *testing.T) {
	t.Parallel()

	p := newCibaPipeline(&capturingUserValidator{subject: "123"})
	t.Cleanup(p.TestServer.Close)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.Root.ServerConfig().SetLogger(logger)
	server := httptest.NewServer(hosting.ScopeMiddleware(p.Root)(hosting.NewMiddleware(logger, failingStoreWriteRouter{}).Use(http.NotFoundHandler())))
	t.Cleanup(server.Close)

	response, err := server.Client().PostForm(server.URL+integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id":     {"client1"},
		"client_secret": {"secret"},
		"scope":         {"openid scope1"},
		"login_hint":    {"bob"},
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if response.StatusCode != http.StatusInternalServerError || string(body) != "Internal Server Error\n" {
		t.Fatalf("response = %d %q, want the fixed 500", response.StatusCode, body)
	}
	if strings.Contains(string(body), requestStoreFailureText) {
		t.Fatalf("response carries the store failure: %q", body)
	}
	record := logs.String()
	if !strings.Contains(record, "level=ERROR msg=\""+requestStoreFailureLog+"\" clientId=client1") ||
		!strings.Contains(record, requestStoreFailureText) {
		t.Fatalf("log = %q, want the request store failure for the client", record)
	}
	if strings.Count(record, requestStoreFailureText) != 1 {
		t.Fatalf("log = %q, want the store failure text in the validator record only", record)
	}
	if !strings.Contains(record, "hosting: endpoint handler failed") {
		t.Fatalf("log = %q, want the hosting middleware record", record)
	}
}
