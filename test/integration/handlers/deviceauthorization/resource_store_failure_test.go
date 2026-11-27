// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package deviceauthorization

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
	"github.com/gonewx/wicket/responses"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// resourceStoreFailureText is the error text of an injected resource store
// failure; no response may carry it, the server log must.
const resourceStoreFailureText = "resource store unreachable: injected-device-detail"

const resourceStoreFailureLog = "Resource store failed while validating requested resources"

// failingResourceStore is a resource store whose lookups all fail.
type failingResourceStore struct {
	storage.ResourceStore
}

func (failingResourceStore) FindResourcesByScope(context.Context, []string) (*storage_models.Resources, error) {
	return nil, errors.New(resourceStoreFailureText)
}

func (failingResourceStore) FindApiResourcesByName(context.Context, []string) ([]*storage_models.ApiResource, error) {
	return nil, errors.New(resourceStoreFailureText)
}

func (failingResourceStore) FindApiScopesByName(context.Context, []string) ([]*storage_models.ApiScope, error) {
	return nil, errors.New(resourceStoreFailureText)
}

func (failingResourceStore) FindIdentityResourcesByScope(context.Context, []string) ([]*storage_models.IdentityResource, error) {
	return nil, errors.New(resourceStoreFailureText)
}

// failingResourceRouter routes the device authorization endpoint to the
// handler the container would build for the request scope, with a resource
// validator over a failing resource store.
type failingResourceRouter struct{}

func (failingResourceRouter) Find(r *http.Request) (hosting.EndpointHandler, error) {
	if r.URL.Path != integration_common.DeviceAuthorization {
		return nil, nil
	}
	scope := hosting.ScopeFrom(r.Context())
	logger := godi.GetRequired[*slog.Logger](scope)
	options := godi.GetRequired[*config_options.WicketOptions](scope)
	validator := validators_impl.NewDeviceAuthorizationRequestValidator(
		options,
		validators_impl.NewResourceValidator(
			failingResourceStore{ResourceStore: godi.GetRequired[storage.ResourceStore](scope)},
			validators_impl.NewScopeParser(),
			logger,
		),
		logger,
	)
	return handlers.NewDeviceAuthorizationHandler(
		godi.GetRequired[validators.ClientSecretValidator](scope),
		validator,
		godi.GetRequired[responses.DeviceAuthorizationResponseGenerator](scope),
		godi.GetRequired[services.ServerUrls](scope),
		options,
		logger,
	), nil
}

// A resource store failure while the device authorization request validator
// checks the requested scopes is answered with the fixed 500 of the hosting
// middleware; its text reaches the server log only.
func TestDeviceAuthorizationResourceStoreFailureIsServerError(t *testing.T) {
	t.Parallel()

	p := newDevicePipeline()
	t.Cleanup(p.TestServer.Close)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.Root.ServerConfig().SetLogger(logger)
	server := httptest.NewServer(hosting.ScopeMiddleware(p.Root)(hosting.NewMiddleware(logger, failingResourceRouter{}).Use(http.NotFoundHandler())))
	t.Cleanup(server.Close)

	response, err := server.Client().PostForm(server.URL+integration_common.DeviceAuthorization, url.Values{
		"client_id":     {deviceClient},
		"client_secret": {secret},
		"scope":         {"openid api1"},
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
	if strings.Contains(string(body), resourceStoreFailureText) {
		t.Fatalf("response carries the store failure: %q", body)
	}
	record := logs.String()
	// DW-614: the record names the Go type of the store error only.
	if !strings.Contains(record, "level=ERROR msg=\""+resourceStoreFailureLog+"\" clientId="+deviceClient+" errorType=*errors.errorString") ||
		strings.Contains(record, resourceStoreFailureText) {
		t.Fatalf("log = %q, want the resource store failure for the client", record)
	}
}
