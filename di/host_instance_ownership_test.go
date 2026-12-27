// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	services_memory "github.com/gonewx/wicket/services/memory"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/validators"
)

type closeCounter struct{ closed atomic.Int32 }

func (c *closeCounter) Close() error { c.closed.Add(1); return nil }

type exampleGrantValidator struct {
	validators.ExtensionGrantValidator
}

func (exampleGrantValidator) GrantType() string { return "urn:example:grant" }

type staticEndpointHandler struct{}

func (staticEndpointHandler) Process(http.ResponseWriter, *http.Request) error { return nil }

// hostInstances injects a closable instance through each method of ServerConfig
// taking one that request scopes must leave open.
var hostInstances = map[string]func(*ServerConfig, *closeCounter){
	"EnableClientRegistration": func(c *ServerConfig, n *closeCounter) {
		c.SetClientRegistrationStore(storage_memory.NewMemoryClientRegistrationStore())
		c.EnableClientRegistration(func(ClientRegistrationServices) (hosting.EndpointHandler, error) {
			return struct {
				hosting.EndpointHandler
				*closeCounter
			}{staticEndpointHandler{}, n}, nil
		})
	},
	"SetAuthorizationCodeStore": func(c *ServerConfig, n *closeCounter) {
		c.SetAuthorizationCodeStore(struct {
			storage.AuthorizationCodeStore
			*closeCounter
		}{storage_impl.NewAuthorizationCodeStore(), n})
	},
	"SetAuthorizationParametersMessageStore": func(c *ServerConfig, n *closeCounter) {
		c.SetAuthorizationParametersMessageStore(struct {
			storage.AuthorizationParametersMessageStore
			*closeCounter
		}{nil, n})
	},
	"SetBackchannelAuthenticationRequestStore": func(c *ServerConfig, n *closeCounter) {
		c.SetBackchannelAuthenticationRequestStore(struct {
			storage.BackchannelAuthenticationRequestStore
			*closeCounter
		}{storage_memory.NewMemoryBackchannelAuthenticationRequestStore(), n})
	},
	"SetBackchannelAuthenticationUserValidator": func(c *ServerConfig, n *closeCounter) {
		c.SetBackchannelAuthenticationUserValidator(struct {
			validators.BackchannelAuthenticationUserValidator
			*closeCounter
		}{nil, n})
	},
	"SetClientCertificateSource": func(c *ServerConfig, n *closeCounter) {
		c.EnableClientCertificateAuthentication(clientcert.Options{})
		c.SetClientCertificateSource(struct {
			clientcert.CertificateSource
			*closeCounter
		}{clientcert.ConnectionCertificateSource{}, n})
	},
	"SetClientRegistrationStore": func(c *ServerConfig, n *closeCounter) {
		c.SetClientRegistrationStore(struct {
			*storage_memory.MemoryClientRegistrationStore
			*closeCounter
		}{storage_memory.NewMemoryClientRegistrationStore(), n})
	},
	"SetClientStore": func(c *ServerConfig, n *closeCounter) {
		store, _ := storage_memory.NewMemoryClientStore(nil)
		c.SetClientStore(struct {
			*storage_memory.MemoryClientStore
			*closeCounter
		}{store, n})
	},
	"SetCustomAuthorizeRequestValidator": func(c *ServerConfig, n *closeCounter) {
		c.SetCustomAuthorizeRequestValidator(struct {
			validators.CustomAuthorizeRequestValidator
			*closeCounter
		}{nil, n})
	},
	"SetCustomTokenRequestValidator": func(c *ServerConfig, n *closeCounter) {
		c.SetCustomTokenRequestValidator(struct {
			validators.CustomTokenRequestValidator
			*closeCounter
		}{nil, n})
	},
	"SetCustomTokenValidator": func(c *ServerConfig, n *closeCounter) {
		c.SetCustomTokenValidator(struct {
			validators.CustomTokenValidator
			*closeCounter
		}{nil, n})
	},
	"SetExtensionGrantValidators": func(c *ServerConfig, n *closeCounter) {
		c.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{struct {
			exampleGrantValidator
			*closeCounter
		}{closeCounter: n}})
	},
	"SetUserCodeGenerators": func(c *ServerConfig, n *closeCounter) {
		c.SetUserCodeGenerators([]services.UserCodeGenerator{struct {
			services.UserCodeGenerator
			*closeCounter
		}{nil, n}})
	},
	"SetDPoPNonceKeys": func(c *ServerConfig, n *closeCounter) {
		c.EnableDPoP(dpop.Options{RequireNonce: true})
		c.AllowInMemoryReplayRegistryFallback()
		c.SetDPoPNonceKeys(struct {
			dpop.NonceKeySource
			*closeCounter
		}{&spyNonceKeys{current: validNonceKey()}, n})
	},
	"SetDeviceFlowStore": func(c *ServerConfig, n *closeCounter) {
		c.SetDeviceFlowStore(struct {
			storage.DeviceFlowStore
			*closeCounter
		}{storage_memory.NewMemoryDeviceFlowStore(), n})
	},
	"SetDistributedCache": func(c *ServerConfig, n *closeCounter) {
		c.SetDistributedCache(struct {
			services.DistributedCache
			*closeCounter
		}{services_memory.NewMemoryDistributedCache(), n})
	},
	"SetPersistedGrantStore": func(c *ServerConfig, n *closeCounter) {
		c.SetPersistedGrantStore(struct {
			storage.PersistedGrantStore
			*closeCounter
		}{storage_memory.NewMemoryPersistedGrantStore(), n})
	},
	"SetProfileProvider": func(c *ServerConfig, n *closeCounter) {
		c.SetProfileProvider(func() services.ProfileService {
			return struct {
				services.ProfileService
				*closeCounter
			}{nil, n}
		})
	},
	"SetPushedAuthorizationDataProtectionProvider": func(c *ServerConfig, n *closeCounter) {
		c.EnablePushedAuthorizationRequests(pushedauth.Options{})
		c.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
		c.SetPushedAuthorizationDataProtectionProvider(struct {
			dp.DataProtectionProvider
			*closeCounter
		}{flippingProtector{}, n})
	},
	"SetPushedAuthorizationRequestStore": func(c *ServerConfig, n *closeCounter) {
		c.EnablePushedAuthorizationRequests(pushedauth.Options{})
		c.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
		c.SetPushedAuthorizationRequestStore(struct {
			storage.PushedAuthorizationRequestStore
			*closeCounter
		}{storage_memory.NewMemoryPushedAuthorizationRequestStore(), n})
	},
	"SetRecordStore": func(c *ServerConfig, n *closeCounter) {
		c.SetRecordStore(struct {
			keymgmt.RecordStore
			*closeCounter
		}{keymgmt.NewMemoryRecordStore(), n})
	},
	"SetReferenceTokenStore": func(c *ServerConfig, n *closeCounter) {
		c.SetReferenceTokenStore(struct {
			storage.ReferenceTokenStore
			*closeCounter
		}{storage_impl.NewReferenceTokenStore(), n})
	},
	"SetRefreshTokenStore": func(c *ServerConfig, n *closeCounter) {
		c.SetRefreshTokenStore(struct {
			storage.RefreshTokenStore
			*closeCounter
		}{storage_impl.NewRefreshTokenStore(), n})
	},
	"SetReplayRegistry": func(c *ServerConfig, n *closeCounter) {
		c.EnableDPoP(dpop.Options{})
		c.SetReplayRegistry(struct {
			replay.Registry
			*closeCounter
		}{replay.NewMemoryRegistry(), n})
	},
	"SetResourceOwnerValidator": func(c *ServerConfig, n *closeCounter) {
		c.SetResourceOwnerValidator(struct {
			validators.ResourceOwnerPasswordValidator
			*closeCounter
		}{nil, n})
	},
	"SetSessionCookieDataProtectionProvider": func(c *ServerConfig, n *closeCounter) {
		c.SetRevokeGrantsOnSessionSubjectChange(true)
		c.SetSessionCookieDataProtectionProvider(struct {
			dp.DataProtectionProvider
			*closeCounter
		}{flippingProtector{}, n})
	},
	"SetSessionStore": func(c *ServerConfig, n *closeCounter) {
		c.SetSessionStore(struct {
			sessionpkg.Store
			*closeCounter
		}{nil, n})
	},
	"SetSigningCredentialStores": func(c *ServerConfig, n *closeCounter) {
		c.SetSigningCredentialStores([]storage.SigningCredentialStore{struct {
			storage.SigningCredentialStore
			*closeCounter
		}{fixedSigningCredentialStore{}, n}})
	},
	"SetUserConsentStore": func(c *ServerConfig, n *closeCounter) {
		c.SetUserConsentStore(struct {
			storage.UserConsentStore
			*closeCounter
		}{storage_impl.NewUserConsentStore(), n})
	},
	"SetValidationKeysStores": func(c *ServerConfig, n *closeCounter) {
		c.SetValidationKeysStores([]storage.ValidationKeysStore{struct {
			storage.ValidationKeysStore
			*closeCounter
		}{nil, n}})
	},
}

// closedWithRequest names the methods whose instances a request scope closes on
// purpose, with the reason.
var closedWithRequest = map[string]string{
	"SetAuthenticationHandlerProvider": "a handler holds the request it was initialized with, so the factory makes one per request and the request scope that asked for it closes it",
}

// providerForms names the methods taking a function in place of the value the
// named method takes; that method calls them, so its test covers both.
var providerForms = map[string]string{
	"SetAuthorizationCodeStoreProvider":                "SetAuthorizationCodeStore",
	"SetAuthorizationParametersMessageStoreProvider":   "SetAuthorizationParametersMessageStore",
	"SetBackchannelAuthenticationRequestStoreProvider": "SetBackchannelAuthenticationRequestStore",
	"SetDeviceFlowStoreProvider":                       "SetDeviceFlowStore",
	"SetDistributedCacheProvider":                      "SetDistributedCache",
	"SetPersistedGrantStoreProvider":                   "SetPersistedGrantStore",
	"SetPushedAuthorizationRequestStoreProvider":       "SetPushedAuthorizationRequestStore",
	"SetRecordStoreProvider":                           "SetRecordStore",
	"SetReferenceTokenStoreProvider":                   "SetReferenceTokenStore",
	"SetRefreshTokenStoreProvider":                     "SetRefreshTokenStore",
	"SetReplayRegistryProvider":                        "SetReplayRegistry",
	"SetSessionStoreProvider":                          "SetSessionStore",
	"SetSigningCredentialStoresProvider":               "SetSigningCredentialStores",
	"SetUserConsentStoreProvider":                      "SetUserConsentStore",
	"SetValidationKeysStoresProvider":                  "SetValidationKeysStores",
}

// noHostInstance names the methods that take no instance the container could
// resolve, with the reason.
var noHostInstance = map[string]string{
	"AddFacebookLogin":                                   "a function that sets options",
	"AddGoogleLogin":                                     "a function that sets options",
	"AddOAuthLogin":                                      "a function that sets options",
	"AuthenticationHandlerProvider":                      "reads a handler factory by scheme name",
	"ClientCertificateMethodEnabled":                     "reads a setting by name",
	"EnableClientCertificateAuthentication":              "options without an instance",
	"EnableDPoP":                                         "options without an instance",
	"EnablePrivateKeyJwt":                                "options holding an *http.Client, which has no Close",
	"EnablePushedAuthorizationRequests":                  "options; the clock is used by the service and not resolved",
	"SetAccountCreationUrl":                              "a string",
	"SetApiResources":                                    "configuration data",
	"SetApiResourcesProvider":                            "configuration data",
	"SetApiScopes":                                       "configuration data",
	"SetApiScopesProvider":                               "configuration data",
	"SetBackChannelLogoutHttpClient":                     "an *http.Client, which has no Close",
	"SetBackchannelAuthenticationNotificationHttpClient": "an *http.Client, which has no Close",
	"SetJwtRequestUriHttpClient":                         "an *http.Client, which has no Close",
	"SetJwtRequestUriPolicy":                             "a function",
	"SetClients":                                         "configuration data",
	"SetClientsProvider":                                 "configuration data",
	"SetDPoPExternalBaseUrl":                             "a string",
	"SetDataProtectionKey":                               "a key",
	"SetExternalFailurePath":                             "a string",
	"SetExternalLoginSeeOtherRedirects":                  "a switch",
	"SetHandleStorage":                                   "a mode",
	"SetIdentityScopes":                                  "configuration data",
	"SetIdentityScopesProvider":                          "configuration data",
	"SetLogger":                                          "a *slog.Logger, which has no Close",
	"SetMaxFormBodySize":                                 "a number",
	"SetRefreshTokenConsumption":                         "a mode",
	"SetRevokeGrantsOnSessionSubjectChange":              "a switch",
	"SetRevokeOnlineRefreshTokensOnLogout":               "a switch",
}

// optionInterfaces are the interface fields of the option structs the methods
// take. None of them is resolved from the container.
var optionInterfaces = []string{"EnablePushedAuthorizationRequests.Clock"}

var handlerSchemes = []string{
	wicket.DefaultCookieAuthenticationScheme,
	wicket.ExternalCookieAuthenticationScheme,
	wicket.GoogleAuthenticationScheme,
	wicket.FacebookAuthenticationScheme,
	wicket.JwtBearerAuthenticationScheme,
}

// TestEveryServerConfigMethodIsClassified fails for a method of ServerConfig
// with a parameter that none or more than one of the tables above names.
func TestEveryServerConfigMethodIsClassified(t *testing.T) {
	config := reflect.TypeFor[*ServerConfig]()
	methods := map[string]bool{}
	var interfaces []string
	for i := range config.NumMethod() {
		method := config.Method(i)
		if method.Type.NumIn() < 2 {
			continue
		}
		methods[method.Name] = true
		tables := 0
		if hostInstances[method.Name] != nil {
			tables++
		}
		for _, table := range []map[string]string{closedWithRequest, providerForms, noHostInstance} {
			if table[method.Name] != "" {
				tables++
			}
		}
		if tables != 1 {
			t.Errorf("%s is named by %d tables, want 1: does it take an instance of the host, and who closes it?", method.Name, tables)
		}
		for j := 1; j < method.Type.NumIn(); j++ {
			interfaces = append(interfaces, interfaceFields(method.Type.In(j), method.Name)...)
		}
	}
	for name := range hostInstances {
		if !methods[name] {
			t.Errorf("hostInstances names %s, which does not exist", name)
		}
	}
	for _, table := range []map[string]string{closedWithRequest, providerForms, noHostInstance} {
		for name := range table {
			if !methods[name] {
				t.Errorf("%s does not exist", name)
			}
		}
	}
	for name, setter := range providerForms {
		if hostInstances[setter] == nil {
			t.Errorf("%s names %s, which hostInstances does not", name, setter)
		}
	}
	if !slices.Equal(interfaces, optionInterfaces) {
		t.Errorf("interface fields of options are %v, want %v", interfaces, optionInterfaces)
	}
}

// interfaceFields returns the paths of the exported interface fields of a
// struct parameter, following nested structs of the module.
func interfaceFields(parameter reflect.Type, path string) []string {
	if parameter.Kind() != reflect.Struct || !strings.HasPrefix(parameter.PkgPath(), "github.com/gonewx/wicket/") {
		return nil
	}
	var found []string
	for i := range parameter.NumField() {
		field := parameter.Field(i)
		if !field.IsExported() {
			continue
		}
		if field.Type.Kind() == reflect.Interface {
			found = append(found, path+"."+field.Name)
		}
		found = append(found, interfaceFields(field.Type, path+"."+field.Name)...)
	}
	return found
}

// TestHandlerSchemesAreComplete compares handlerSchemes with the handlers the
// generated container registers by scheme.
func TestHandlerSchemesAreComplete(t *testing.T) {
	scope := reflect.TypeFor[*RootScope]()
	registered := 0
	for i := range scope.NumMethod() {
		if strings.HasPrefix(scope.Method(i).Name, "NewHandler_") {
			registered++
		}
	}
	if registered != len(handlerSchemes) {
		t.Errorf("the container registers %d handlers by scheme, handlerSchemes names %d", registered, len(handlerSchemes))
	}
}

// closuresByRequestScopes resolves every service of the container in each of
// two request scopes, closes them and returns how often the injected instance
// was closed.
func closuresByRequestScopes(t *testing.T, inject func(*ServerConfig, *closeCounter)) int32 {
	t.Helper()
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	config := root.ServerConfig()
	config.AllowInMemoryFallback()
	config.SetHandleStorage(storage.HandleStorageHashed)
	var counter closeCounter
	inject(config, &counter)
	config.Freeze()
	for range 2 {
		scope := root.CreateScope()
		for service := range rootTypeIndex {
			scope.GetService(service)
		}
		for _, scheme := range handlerSchemes {
			godi.GetRequiredKeyed[auth.Handler](scope, scheme)
		}
		if err := scope.Close(); err != nil {
			t.Fatalf("close scope: %v", err)
		}
	}
	return counter.closed.Load()
}

func TestRequestScopeLeavesHostInstancesOpen(t *testing.T) {
	for name, inject := range hostInstances {
		t.Run(name, func(t *testing.T) {
			if closed := closuresByRequestScopes(t, inject); closed != 0 {
				t.Errorf("closed %d times by request scopes", closed)
			}
		})
	}
}

func TestRootCloseLeavesRequestExtensionsOpen(t *testing.T) {
	for _, name := range []string{
		"SetCustomAuthorizeRequestValidator", "SetCustomTokenRequestValidator", "SetCustomTokenValidator",
		"SetExtensionGrantValidators", "SetUserCodeGenerators",
	} {
		root, err := NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		config := root.ServerConfig()
		config.AllowInMemoryFallback()
		var counter closeCounter
		hostInstances[name](config, &counter)
		config.Freeze()
		root.NewCustomAuthorizeRequestValidator()
		root.NewCustomTokenRequestValidator()
		root.NewCustomTokenValidator()
		root.NewPtr_ExtensionGrantValidator()
		root.NewUserCodeService()
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		if closed := counter.closed.Load(); closed != 0 {
			t.Errorf("%s: closed %d times with the root", name, closed)
		}
	}
}

// TestRequestScopeClosesAuthenticationHandlers checks the exception named in
// closedWithRequest: every handler is closed once, by the scope that asked.
func TestRequestScopeClosesAuthenticationHandlers(t *testing.T) {
	closed := closuresByRequestScopes(t, func(c *ServerConfig, n *closeCounter) {
		for _, scheme := range handlerSchemes {
			c.SetAuthenticationHandlerProvider(scheme, func(godi.Provider) auth.Handler {
				return struct {
					auth.Handler
					*closeCounter
				}{nil, n}
			})
		}
	})
	if want := int32(2 * len(handlerSchemes)); closed != want {
		t.Errorf("closed %d handlers, want %d", closed, want)
	}
}
