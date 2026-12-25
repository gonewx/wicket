// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/clientregistration"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

// Scopes of the client registration host.
const (
	// ClientRegistrationHostApiScope is the API scope the host serves.
	ClientRegistrationHostApiScope = "api"
)

// ClientRegistrationHostOptions configures a client registration host.
type ClientRegistrationHostOptions struct {
	// Registration is passed to clientregistration.Enable. A nil
	// Admission enables open registration; nil scope lists allow and
	// default to every scope the host serves.
	Registration clientregistration.Options
	// Declare runs on the server configuration before Freeze, after the
	// host's own declarations.
	Declare func(*di.ServerConfig)
	// ApiResourceSecret, when not empty, makes the host serve an API
	// resource named ClientRegistrationHostApiScope over the API scope,
	// which introspects tokens with this secret.
	ApiResourceSecret string
}

// ClientRegistrationHost is a wicket host with dynamic client registration,
// assembled from the exported surface alone: the composition root, the
// server configuration with the in-memory client registration store, the
// client registration package and the server host, behind an httptest
// server. It has no static client list; every client is registered.
type ClientRegistrationHost struct {
	Root       *di.Root
	Options    *config_options.WicketOptions
	Store      *storage_memory.MemoryClientRegistrationStore
	TestServer *httptest.Server
}

// NewClientRegistrationHost assembles, freezes and starts a host. It is
// closed with the test.
func NewClientRegistrationHost(t testing.TB, options ClientRegistrationHostOptions) *ClientRegistrationHost {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfg := root.ServerConfig()
	cfg.SetLogger(logger)
	signing, validation, err := clientRegistrationHostSigningKey()
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	cfg.SetSigningCredentialStores(signing)
	cfg.SetValidationKeysStores(validation)

	apiScope := storage_models.NewApiScope()
	apiScope.Name = ClientRegistrationHostApiScope
	cfg.SetApiScopes([]*storage_models.ApiScope{apiScope})
	if options.ApiResourceSecret != "" {
		resource := storage_models.NewApiResource()
		resource.Name = ClientRegistrationHostApiScope
		resource.Scopes = []string{ClientRegistrationHostApiScope}
		secret := storage_models.NewSecret()
		secret.Value = utils.Sha256(options.ApiResourceSecret)
		resource.ApiSecrets = []*storage_models.Secret{secret}
		cfg.SetApiResources([]*storage_models.ApiResource{resource})
	}
	// One identity scope keeps the order of the discovery scope and claim
	// lists the same from request to request.
	cfg.SetIdentityScopes([]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()})
	userStore := test.NewTestUserStore([]*test.TestUser{test.NewTestUser()})
	cfg.SetProfileProvider(func() services.ProfileService { return test.NewTestUserProfileService(userStore, logger) })
	cfg.SetAuthenticationHandlerProvider(wicket.DefaultCookieAuthenticationScheme, func(p godi.Provider) auth.Handler {
		return NewCookieAuthenticationHandler(godi.GetRequired[services.UserSession](p))
	})
	if err := godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(
		auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie"),
	); err != nil {
		t.Fatalf("AddScheme: %v", err)
	}

	store := storage_memory.NewMemoryClientRegistrationStore()
	cfg.SetClientRegistrationStore(store)
	cfg.AllowInMemoryFallback()

	registration := options.Registration
	if registration.Admission == nil {
		registration.Admission = clientregistration.OpenRegistration()
	}
	served := []string{wicket.StandardScopesOpenId, ClientRegistrationHostApiScope}
	if registration.AllowedScopes == nil {
		registration.AllowedScopes = served
	}
	if registration.DefaultScopes == nil {
		registration.DefaultScopes = served
	}
	clientregistration.Enable(cfg, registration)
	if options.Declare != nil {
		options.Declare(cfg)
	}

	wicketOptions := godi.GetRequired[*config_options.WicketOptions](root)
	wicketOptions.KeyManagement.Enabled = false
	// The address is taken before Freeze, which wants a fixed issuer once
	// private_key_jwt is enabled.
	testServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	t.Cleanup(testServer.Close)
	wicketOptions.IssuerUri = "http://" + testServer.Listener.Addr().String()
	wicketOptions.UserInteraction.LoginUrl = wicket.UIConstantsDefaultRoutePathsLogin
	wicketOptions.UserInteraction.LoginReturnUrlParameter = wicket.UIConstantsDefaultRoutePathParamsLogin
	wicketOptions.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
	cfg.Freeze()

	host, err := server.DefaultServer(root, server.WithLogger(logger))
	if err != nil {
		t.Fatalf("DefaultServer: %v", err)
	}
	testServer.Config.Handler = hosting.ScopeMiddleware(root)(host.UseWicket()(http.NotFoundHandler()))
	testServer.Start()

	return &ClientRegistrationHost{
		Root:       root,
		Options:    wicketOptions,
		Store:      store,
		TestServer: testServer,
	}
}

// ClientStore resolves the client store every read path of the host uses,
// the validating decorator over the registration store.
func (h *ClientRegistrationHost) ClientStore(t testing.TB) storage.ClientStore {
	t.Helper()
	scope := h.Root.CreateScope()
	t.Cleanup(func() { _ = scope.Close() })
	return godi.GetRequired[storage.ClientStore](scope)
}

// clientRegistrationHostSigningKey makes the ES256 key the host signs
// tokens with, named by its RFC 7638 thumbprint.
func clientRegistrationHostSigningKey() ([]storage.SigningCredentialStore, []storage.ValidationKeysStore, error) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	point, err := raw.PublicKey.Bytes()
	if err != nil {
		return nil, nil, err
	}
	encode := base64.RawURLEncoding.EncodeToString
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, encode(point[1:33]), encode(point[33:65]))
	sum := sha256.Sum256([]byte(canonical))
	credential, err := tokens.NewSigningCredentials(raw, tokens.WithAlgorithm("ES256"), tokens.WithKid(encode(sum[:])))
	if err != nil {
		return nil, nil, err
	}
	return []storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(credential)},
		[]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
			{Key: &raw.PublicKey, SigningAlgorithm: credential.Algorithm},
		})}, nil
}
