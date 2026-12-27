// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// serverConfigMutator is one exported ServerConfig mutator: its name, as the
// after-Freeze panic names it, and a call with arguments it accepts on a fresh
// configuration.
type serverConfigMutator struct {
	name string
	call func(*ServerConfig)
}

// serverConfigMutators lists every exported ServerConfig mutator except
// SetLogger. TestServerConfigMutatorTableIsComplete keeps it complete.
var serverConfigMutators = []serverConfigMutator{
	{"AddFacebookLogin", func(c *ServerConfig) { c.AddFacebookLogin("Facebook", func(*facebook.Options) {}) }},
	{"AddGoogleLogin", func(c *ServerConfig) { c.AddGoogleLogin("Google", func(*google.Options) {}) }},
	{"AddOAuthLogin", func(c *ServerConfig) { c.AddOAuthLogin("Example", func(*oauthcore.Options) {}) }},
	{"AllowInMemoryFallback", (*ServerConfig).AllowInMemoryFallback},
	{"AllowInMemoryReplayRegistryFallback", (*ServerConfig).AllowInMemoryReplayRegistryFallback},
	{"AllowLoginHintAsSubject", (*ServerConfig).AllowLoginHintAsSubject},
	{"AllowUnscopedTokenClaims", (*ServerConfig).AllowUnscopedTokenClaims},
	{"DeclareBackchannelAuthenticationDecisionsNotified", (*ServerConfig).DeclareBackchannelAuthenticationDecisionsNotified},
	{"EnableClientCertificateAuthentication", func(c *ServerConfig) { c.EnableClientCertificateAuthentication(clientcert.Options{}) }},
	{"EnableClientRegistration", func(c *ServerConfig) {
		c.EnableClientRegistration(func(ClientRegistrationServices) (hosting.EndpointHandler, error) { return nil, nil })
	}},
	{"SetCustomAuthorizeRequestValidator", func(c *ServerConfig) { c.SetCustomAuthorizeRequestValidator(nil) }},
	{"SetCustomTokenRequestValidator", func(c *ServerConfig) { c.SetCustomTokenRequestValidator(nil) }},
	{"SetCustomTokenValidator", func(c *ServerConfig) { c.SetCustomTokenValidator(nil) }},
	{"SetExtensionGrantValidators", func(c *ServerConfig) { c.SetExtensionGrantValidators(nil) }},
	{"SetUserCodeGenerators", func(c *ServerConfig) { c.SetUserCodeGenerators(nil) }},
	{"EnableDPoP", func(c *ServerConfig) { c.EnableDPoP(dpop.Options{}) }},
	{"EnableCors", (*ServerConfig).EnableCors},
	{"EnableDataProtection", (*ServerConfig).EnableDataProtection},
	{"EnableHighSecurityProfile", (*ServerConfig).EnableHighSecurityProfile},
	{"EnablePrivateKeyJwt", func(c *ServerConfig) { c.EnablePrivateKeyJwt(clientassertion.Options{}) }},
	{"EnablePushedAuthorizationRequests", func(c *ServerConfig) { c.EnablePushedAuthorizationRequests(pushedauth.Options{}) }},
	{"RefuseClientRegistrationPrivateNetworkUris", (*ServerConfig).RefuseClientRegistrationPrivateNetworkUris},
	{"RequireAsymmetricRequestObjects", (*ServerConfig).RequireAsymmetricRequestObjects},
	{"RequireClientCredentialsAuthentication", (*ServerConfig).RequireClientCredentialsAuthentication},
	{"RequireRequestedAcr", (*ServerConfig).RequireRequestedAcr},
	{"SetAccountCreationUrl", func(c *ServerConfig) { c.SetAccountCreationUrl("/account/create") }},
	{"SetApiResources", func(c *ServerConfig) { c.SetApiResources(nil) }},
	{"SetApiResourcesProvider", func(c *ServerConfig) {
		c.SetApiResourcesProvider(func() []*storage_models.ApiResource { return nil })
	}},
	{"SetApiScopes", func(c *ServerConfig) { c.SetApiScopes(nil) }},
	{"SetApiScopesProvider", func(c *ServerConfig) { c.SetApiScopesProvider(func() []*storage_models.ApiScope { return nil }) }},
	{"SetAuthenticationHandlerProvider", func(c *ServerConfig) {
		c.SetAuthenticationHandlerProvider("scheme", func(godi.Provider) auth.Handler { return nil })
	}},
	{"SetAuthorizationCodeStore", func(c *ServerConfig) { c.SetAuthorizationCodeStore(nil) }},
	{"SetAuthorizationCodeStoreProvider", func(c *ServerConfig) {
		c.SetAuthorizationCodeStoreProvider(func() storage.AuthorizationCodeStore { return nil })
	}},
	{"SetAuthorizationParametersMessageStore", func(c *ServerConfig) { c.SetAuthorizationParametersMessageStore(nil) }},
	{"SetAuthorizationParametersMessageStoreProvider", func(c *ServerConfig) {
		c.SetAuthorizationParametersMessageStoreProvider(func() storage.AuthorizationParametersMessageStore { return nil })
	}},
	{"SetBackChannelLogoutHttpClient", func(c *ServerConfig) { c.SetBackChannelLogoutHttpClient(&http.Client{}) }},
	{"SetBackchannelAuthenticationNotificationHttpClient", func(c *ServerConfig) {
		c.SetBackchannelAuthenticationNotificationHttpClient(&http.Client{})
	}},
	{"SetJwtRequestUriHttpClient", func(c *ServerConfig) { c.SetJwtRequestUriHttpClient(&http.Client{}) }},
	{"SetJwtRequestUriPolicy", func(c *ServerConfig) { c.SetJwtRequestUriPolicy(nil) }},
	{"SetBackchannelAuthenticationRequestStore", func(c *ServerConfig) { c.SetBackchannelAuthenticationRequestStore(nil) }},
	{"SetBackchannelAuthenticationRequestStoreProvider", func(c *ServerConfig) {
		c.SetBackchannelAuthenticationRequestStoreProvider(func() storage.BackchannelAuthenticationRequestStore { return nil })
	}},
	{"SetBackchannelAuthenticationUserValidator", func(c *ServerConfig) { c.SetBackchannelAuthenticationUserValidator(nil) }},
	{"SetClientCertificateSource", func(c *ServerConfig) { c.SetClientCertificateSource(nil) }},
	{"SetClientRegistrationStore", func(c *ServerConfig) { c.SetClientRegistrationStore(nil) }},
	{"SetClientStore", func(c *ServerConfig) { c.SetClientStore(nil) }},
	{"SetClients", func(c *ServerConfig) { c.SetClients(nil) }},
	{"SetClientsProvider", func(c *ServerConfig) { c.SetClientsProvider(func() []*storage_models.Client { return nil }) }},
	{"SetDPoPExternalBaseUrl", func(c *ServerConfig) { c.SetDPoPExternalBaseUrl("https://issuer.example") }},
	{"SetDPoPNonceKeys", func(c *ServerConfig) { c.SetDPoPNonceKeys(dpop.NonceKeySource(nil)) }},
	{"SetDataProtectionKey", func(c *ServerConfig) { c.SetDataProtectionKey(make([]byte, 64)) }},
	{"SetDeviceFlowStore", func(c *ServerConfig) { c.SetDeviceFlowStore(nil) }},
	{"SetDeviceFlowStoreProvider", func(c *ServerConfig) {
		c.SetDeviceFlowStoreProvider(func() storage.DeviceFlowStore { return nil })
	}},
	{"SetDistributedCache", func(c *ServerConfig) { c.SetDistributedCache(nil) }},
	{"SetDistributedCacheProvider", func(c *ServerConfig) {
		c.SetDistributedCacheProvider(func() services.DistributedCache { return nil })
	}},
	{"SetExternalFailurePath", func(c *ServerConfig) { c.SetExternalFailurePath("/failure") }},
	{"SetExternalLoginSeeOtherRedirects", func(c *ServerConfig) { c.SetExternalLoginSeeOtherRedirects(true) }},
	{"SetIdentityScopes", func(c *ServerConfig) { c.SetIdentityScopes(nil) }},
	{"SetIdentityScopesProvider", func(c *ServerConfig) {
		c.SetIdentityScopesProvider(func() []*storage_models.IdentityResource { return nil })
	}},
	{"SetMaxFormBodySize", func(c *ServerConfig) { c.SetMaxFormBodySize(hosting.DefaultMaxFormBodyBytes) }},
	{"SetPersistedGrantStore", func(c *ServerConfig) { c.SetPersistedGrantStore(nil) }},
	{"SetPersistedGrantStoreProvider", func(c *ServerConfig) {
		c.SetPersistedGrantStoreProvider(func() storage.PersistedGrantStore { return nil })
	}},
	{"SetProfileProvider", func(c *ServerConfig) { c.SetProfileProvider(func() services.ProfileService { return nil }) }},
	{"SetPushedAuthorizationDataProtectionProvider", func(c *ServerConfig) {
		c.SetPushedAuthorizationDataProtectionProvider(nil)
	}},
	{"SetPushedAuthorizationRequestStore", func(c *ServerConfig) { c.SetPushedAuthorizationRequestStore(nil) }},
	{"SetPushedAuthorizationRequestStoreProvider", func(c *ServerConfig) {
		c.SetPushedAuthorizationRequestStoreProvider(func() storage.PushedAuthorizationRequestStore { return nil })
	}},
	{"SetRecordStore", func(c *ServerConfig) { c.SetRecordStore(nil) }},
	{"SetRecordStoreProvider", func(c *ServerConfig) { c.SetRecordStoreProvider(func() keymgmt.RecordStore { return nil }) }},
	{"SetReferenceTokenStore", func(c *ServerConfig) { c.SetReferenceTokenStore(nil) }},
	{"SetReferenceTokenStoreProvider", func(c *ServerConfig) {
		c.SetReferenceTokenStoreProvider(func() storage.ReferenceTokenStore { return nil })
	}},
	{"SetRefreshTokenConsumption", func(c *ServerConfig) {
		c.SetRefreshTokenConsumption(services.RefreshTokenKeptOnRedemption)
	}},
	{"SetHandleStorage", func(c *ServerConfig) { c.SetHandleStorage(storage.HandleStorageHashed) }},
	{"SetRefreshTokenStore", func(c *ServerConfig) { c.SetRefreshTokenStore(nil) }},
	{"SetRefreshTokenStoreProvider", func(c *ServerConfig) {
		c.SetRefreshTokenStoreProvider(func() storage.RefreshTokenStore { return nil })
	}},
	{"SetReplayRegistry", func(c *ServerConfig) { c.SetReplayRegistry(nil) }},
	{"SetReplayRegistryProvider", func(c *ServerConfig) { c.SetReplayRegistryProvider(func() replay.Registry { return nil }) }},
	{"SetResourceOwnerValidator", func(c *ServerConfig) { c.SetResourceOwnerValidator(nil) }},
	{"SetRevokeGrantsOnSessionSubjectChange", func(c *ServerConfig) { c.SetRevokeGrantsOnSessionSubjectChange(true) }},
	{"SetRevokeOnlineRefreshTokensOnLogout", func(c *ServerConfig) { c.SetRevokeOnlineRefreshTokensOnLogout(true) }},
	{"SetSessionCookieDataProtectionProvider", func(c *ServerConfig) { c.SetSessionCookieDataProtectionProvider(nil) }},
	{"SetSessionStore", func(c *ServerConfig) { c.SetSessionStore(nil) }},
	{"SetSessionStoreProvider", func(c *ServerConfig) { c.SetSessionStoreProvider(func() sessionpkg.Store { return nil }) }},
	{"SetSigningCredentialStores", func(c *ServerConfig) { c.SetSigningCredentialStores(nil) }},
	{"SetSigningCredentialStoresProvider", func(c *ServerConfig) {
		c.SetSigningCredentialStoresProvider(func() []storage.SigningCredentialStore { return nil })
	}},
	{"SetUserConsentStore", func(c *ServerConfig) { c.SetUserConsentStore(nil) }},
	{"SetUserConsentStoreProvider", func(c *ServerConfig) {
		c.SetUserConsentStoreProvider(func() storage.UserConsentStore { return nil })
	}},
	{"SetValidationKeysStores", func(c *ServerConfig) { c.SetValidationKeysStores(nil) }},
	{"SetValidationKeysStoresProvider", func(c *ServerConfig) {
		c.SetValidationKeysStoresProvider(func() []storage.ValidationKeysStore { return nil })
	}},
}

func discardFreezeLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// frozenServerConfig returns a configuration that passed Freeze.
func frozenServerConfig(t *testing.T) *ServerConfig {
	t.Helper()
	config := &ServerConfig{}
	config.SetLogger(discardFreezeLogger())
	config.AllowInMemoryFallback()
	config.Freeze()
	return config
}

func TestServerConfigMutatorsPanicAfterFreeze(t *testing.T) {
	t.Parallel()

	for _, mutator := range serverConfigMutators {
		t.Run(mutator.name, func(t *testing.T) {
			t.Parallel()

			mutator.call(&ServerConfig{})

			config := frozenServerConfig(t)
			text := panicText(t, func() { mutator.call(config) })
			if text != mutator.name+" must not be called after Freeze" {
				t.Fatalf("panic text %q", text)
			}
		})
	}
}

// TestServerConfigMutatorTableIsComplete fails when an exported mutator is
// added without being listed in serverConfigMutators.
func TestServerConfigMutatorTableIsComplete(t *testing.T) {
	t.Parallel()

	listed := map[string]bool{}
	for _, mutator := range serverConfigMutators {
		if listed[mutator.name] {
			t.Fatalf("mutator %s listed twice", mutator.name)
		}
		listed[mutator.name] = true
	}
	configType := reflect.TypeFor[*ServerConfig]()
	for i := range configType.NumMethod() {
		name := configType.Method(i).Name
		if name == "SetLogger" {
			continue
		}
		for _, prefix := range []string{"Add", "Set", "Allow", "Enable", "Require", "Refuse"} {
			if strings.HasPrefix(name, prefix) && !listed[name] {
				t.Errorf("exported mutator %s is not in serverConfigMutators", name)
			}
		}
	}
	for name := range listed {
		if _, ok := configType.MethodByName(name); !ok {
			t.Errorf("serverConfigMutators lists %s, which *ServerConfig does not have", name)
		}
	}
}

func TestServerConfigSetLoggerAfterFreeze(t *testing.T) {
	t.Parallel()

	config := frozenServerConfig(t)
	capture, _ := bufferLogger(slog.LevelDebug)
	config.SetLogger(capture)

	if config.Logger() != capture {
		t.Fatal("SetLogger after Freeze did not take effect")
	}
}

// TestFreezeWarnsToDefaultLoggerWithoutHostLogger replaces defaultLogger, so
// it must not run in parallel.
func TestFreezeWarnsToDefaultLoggerWithoutHostLogger(t *testing.T) {
	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	previous := defaultLogger
	defaultLogger = func() *slog.Logger { return fallback }
	t.Cleanup(func() { defaultLogger = previous })

	config := &ServerConfig{}
	config.AllowInMemoryFallback()
	config.Freeze()

	if !strings.Contains(fallbackOut.String(), "optional store seam not injected by host") {
		t.Fatalf("default logger output %q", fallbackOut.String())
	}
}

// TestFreezeWarnsToHostLogger replaces defaultLogger, so it must not run in
// parallel.
func TestFreezeWarnsToHostLogger(t *testing.T) {
	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	previous := defaultLogger
	defaultLogger = func() *slog.Logger { return fallback }
	t.Cleanup(func() { defaultLogger = previous })

	capture, captureOut := bufferLogger(slog.LevelDebug)
	config := &ServerConfig{}
	config.SetLogger(capture)
	config.AllowInMemoryFallback()
	config.Freeze()

	if !strings.Contains(captureOut.String(), "optional store seam not injected by host") {
		t.Fatalf("host logger output %q", captureOut.String())
	}
	if fallbackOut.Len() != 0 {
		t.Fatalf("default logger output %q", fallbackOut.String())
	}
}

func TestDefaultServerLoggerFollowsServerConfigSetLogger(t *testing.T) {
	t.Parallel()

	root, err := NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	s, err := server.DefaultServer(root)
	if err != nil {
		t.Fatalf("DefaultServer: %v", err)
	}
	capture, captureOut := bufferLogger(slog.LevelDebug)
	root.ServerConfig().SetLogger(capture)
	s.Logger.Info("through server")

	if !strings.Contains(captureOut.String(), "msg=\"through server\"") {
		t.Fatalf("captured %q", captureOut.String())
	}
}

// TestDefaultServerPipelineLogsFollowServerConfigSetLogger checks a log the
// server emits on its own code path (UseWicket's startup validation) after
// the host sets its logger past DefaultServer.
func TestDefaultServerPipelineLogsFollowServerConfigSetLogger(t *testing.T) {
	t.Parallel()

	root, err := NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	config := root.ServerConfig()
	config.SetLogger(discardFreezeLogger())
	config.AllowInMemoryFallback()
	config.Freeze()

	s, err := server.DefaultServer(root)
	if err != nil {
		t.Fatalf("DefaultServer: %v", err)
	}
	capture, captureOut := bufferLogger(slog.LevelDebug)
	config.SetLogger(capture)
	_ = s.UseWicket()

	if !strings.Contains(captureOut.String(), "Starting wicket authorization server") {
		t.Fatalf("captured %q", captureOut.String())
	}
}
