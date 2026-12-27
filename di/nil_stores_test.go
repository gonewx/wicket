// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"crypto/elliptic"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/server"
	services_impl "github.com/gonewx/wicket/services/impl"
	services_memory "github.com/gonewx/wicket/services/memory"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// How Freeze answers a nil. Any other text is that of another check.
const (
	nilAccepted = ""
	nilRefused  = "the host set nil with: "
)

// nilSetting is a setting of an instance of the host: what happens to a nil and
// to an interface that holds a nil pointer.
type nilSetting struct {
	// typed is a nil pointer of a type the setting takes.
	typed any
	// use turns on what makes the setting needed; nil when it always is.
	use func(root *Root, cfg *ServerConfig)
	// untyped and pointer are the answers while the setting is needed or not
	// and its fallback is declared or not.
	untyped, pointer func(needed, fallback bool) string
}

func always(answer string) func(bool, bool) string {
	return func(bool, bool) string { return answer }
}

func whenNeeded(answer string) func(bool, bool) string {
	return func(needed, _ bool) string {
		if needed {
			return answer
		}
		return nilAccepted
	}
}

func withoutFallback(needed, fallback bool) string {
	if needed && !fallback {
		return nilRefused
	}
	return nilAccepted
}

func requiredStore(typed any) nilSetting {
	return nilSetting{typed: typed, untyped: withoutFallback, pointer: always(nilRefused)}
}

func useSessions(root *Root, _ *ServerConfig) {
	godi.GetRequired[*config_options.WicketOptions](root).ServerSideSessions.Enabled = true
}

func useKeyManagement(root *Root, cfg *ServerConfig) {
	options := godi.GetRequired[*config_options.WicketOptions](root).KeyManagement
	options.Enabled = true
	options.AllowedAlgorithms, options.DefaultAlgorithm = []string{keymgmt.AlgES256}, keymgmt.AlgES256
	cfg.SetSigningCredentialStores(nil)
	cfg.SetValidationKeysStores(nil)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(1))
}

func usePushedAuthorization(_ *Root, cfg *ServerConfig) {
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
}

var nilSettings = map[string]nilSetting{
	"SetAuthorizationCodeStore":                requiredStore((*storage_impl.AuthorizationCodeStore)(nil)),
	"SetBackchannelAuthenticationRequestStore": requiredStore((*storage_memory.MemoryBackchannelAuthenticationRequestStore)(nil)),
	"SetDeviceFlowStore":                       requiredStore((*storage_memory.MemoryDeviceFlowStore)(nil)),
	"SetDistributedCache":                      requiredStore((*services_memory.MemoryDistributedCache)(nil)),
	"SetPersistedGrantStore":                   requiredStore((*storage_memory.MemoryPersistedGrantStore)(nil)),
	"SetReferenceTokenStore":                   requiredStore((*storage_impl.ReferenceTokenStore)(nil)),
	"SetRefreshTokenStore":                     requiredStore((*storage_impl.RefreshTokenStore)(nil)),
	"SetUserConsentStore":                      requiredStore((*storage_impl.UserConsentStore)(nil)),

	"SetSessionStore": {(*sessionpkg.MemoryStore)(nil), useSessions, withoutFallback, whenNeeded(nilRefused)},
	"SetRecordStore":  {(*keymgmt.MemoryRecordStore)(nil), useKeyManagement, withoutFallback, whenNeeded(nilRefused)},
	"SetReplayRegistry": {(*replay.MemoryRegistry)(nil), func(_ *Root, cfg *ServerConfig) { cfg.EnableDPoP(dpop.Options{}) },
		withoutFallback, whenNeeded(nilRefused)},

	"SetPushedAuthorizationRequestStore": {(*storage_memory.MemoryPushedAuthorizationRequestStore)(nil), usePushedAuthorization,
		whenNeeded(nilRefused), whenNeeded(nilRefused)},
	"SetPushedAuthorizationDataProtectionProvider": {(*services_impl.AEADDataProtectionProvider)(nil), usePushedAuthorization,
		whenNeeded("is required by an enabled feature"), whenNeeded(nilRefused)},
	"SetSessionCookieDataProtectionProvider": {(*services_impl.AEADDataProtectionProvider)(nil),
		func(_ *Root, cfg *ServerConfig) { cfg.SetRevokeGrantsOnSessionSubjectChange(true) },
		whenNeeded("is required by SetRevokeGrantsOnSessionSubjectChange"), whenNeeded(nilRefused)},

	"SetClientStore": {typed: (*storage_memory.MemoryClientStore)(nil), untyped: always(nilAccepted), pointer: always(nilRefused)},
	"SetClientRegistrationStore": {(*storage_memory.MemoryClientRegistrationStore)(nil), func(_ *Root, cfg *ServerConfig) {
		cfg.EnableClientRegistration(func(ClientRegistrationServices) (hosting.EndpointHandler, error) { return staticEndpointHandler{}, nil })
	}, whenNeeded("is required by an enabled feature"), always(nilRefused)},
	"SetAuthorizationParametersMessageStore": {typed: (*stubAuthorizationParametersMessageStore)(nil), untyped: always(nilAccepted), pointer: always(nilRefused)},

	"SetValidationKeysStores": {typed: (*storage_memory.MemoryValidationKeysStore)(nil), untyped: always(nilRefused), pointer: always(nilRefused)},
	// Automatic key management signs in place of these stores.
	"SetSigningCredentialStores": {(*storage_memory.MemorySigningCredentialStore)(nil), useKeyManagement,
		whenNotManaged(nilAccepted), whenNotManaged("signing credential stores are configured as well")},
}

func whenNotManaged(managed string) func(bool, bool) string {
	return func(isManaged, _ bool) string {
		if isManaged {
			return managed
		}
		return unusableCredentialsText + "signing credential store 0 is nil"
	}
}

// nilElsewhere are the settings that hold no store. A nil keeps its meaning.
var nilElsewhere = []string{
	"SetBackchannelAuthenticationUserValidator",
	"SetClientCertificateSource",
	"SetCustomAuthorizeRequestValidator",
	"SetCustomTokenRequestValidator",
	"SetCustomTokenValidator",
	"SetDPoPNonceKeys",
	"SetExtensionGrantValidators",
	"SetResourceOwnerValidator",
	"SetUserCodeGenerators",
}

func TestEverySettingOfAnInstanceDecidesAboutNil(t *testing.T) {
	t.Parallel()

	found := 0
	config := reflect.TypeFor[*ServerConfig]()
	for i := range config.NumMethod() {
		method := config.Method(i)
		if !strings.HasPrefix(method.Name, "Set") || method.Type.NumIn() != 2 {
			continue
		}
		parameter := method.Type.In(1)
		if parameter.Kind() == reflect.Slice {
			parameter = parameter.Elem()
		}
		if parameter.Kind() != reflect.Interface {
			continue
		}
		found++
		_, decided := nilSettings[method.Name]
		if decided == slices.Contains(nilElsewhere, method.Name) {
			t.Errorf("%s has to be in exactly one of nilSettings and nilElsewhere", method.Name)
		}
	}
	if want := len(nilSettings) + len(nilElsewhere); found != want {
		t.Errorf("%d settings take an instance, the tables name %d", found, want)
	}
}

// setByName calls the setter of cfg with value, or with a list of it.
func setByName(cfg *ServerConfig, setter string, value any) {
	method := reflect.ValueOf(cfg).MethodByName(setter)
	parameter := method.Type().In(0)
	argument := reflect.New(parameter).Elem()
	target := argument
	if parameter.Kind() == reflect.Slice {
		argument = reflect.MakeSlice(parameter, 1, 1)
		target = argument.Index(0)
	}
	if value != nil {
		target.Set(reflect.ValueOf(value))
	}
	method.Call([]reflect.Value{argument})
}

func injectMemoryStores(cfg *ServerConfig) {
	cfg.SetPersistedGrantStore(storage_memory.NewMemoryPersistedGrantStore())
	cfg.SetDeviceFlowStore(storage_memory.NewMemoryDeviceFlowStore())
	cfg.SetBackchannelAuthenticationRequestStore(storage_memory.NewMemoryBackchannelAuthenticationRequestStore())
	cfg.SetAuthorizationCodeStore(storage_impl.NewAuthorizationCodeStore())
	cfg.SetRefreshTokenStore(storage_impl.NewRefreshTokenStore())
	cfg.SetReferenceTokenStore(storage_impl.NewReferenceTokenStore())
	cfg.SetUserConsentStore(storage_impl.NewUserConsentStore())
	cfg.SetSessionStore(sessionpkg.NewMemoryStore(services_impl.NewSystemClock()))
	cfg.SetDistributedCache(services_memory.NewMemoryDistributedCache())
	cfg.SetRecordStore(keymgmt.NewMemoryRecordStore())
}

// nilHost is a host with a working configuration, of memory stores of its own
// or of the fallbacks.
func nilHost(t *testing.T, fallback bool) (*Root, *ServerConfig) {
	t.Helper()
	root := newClientSeamRoot(t)
	cfg := root.ServerConfig()
	cfg.SetLogger(discardFreezeLogger())
	cfg.SetHandleStorage(storage.HandleStorageHashed)
	if fallback {
		cfg.AllowInMemoryFallback()
		cfg.AllowInMemoryReplayRegistryFallback()
	} else {
		injectMemoryStores(cfg)
	}
	godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = "https://issuer.example"
	key := ecKey(elliptic.P256())
	cfg.SetSigningCredentialStores(signingStoresOf(credentialOf("good", "ES256", key)))
	cfg.SetValidationKeysStores([]storage.ValidationKeysStore{
		storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{validationKeyOf("good", "ES256", &key.PublicKey)}),
	})

	secret := []*storage_models.Secret{{Value: utils.Sha256("secret"), Type: "SharedSecret"}}
	client := func(id string, grants []string, tokenType wicket.AccessTokenType) *storage_models.Client {
		c := storage_models.NewClient()
		c.ClientId, c.ClientSecrets, c.AllowedScopes, c.AccessTokenType = id, secret, []string{"api"}, tokenType
		c.RedirectUris = []string{"https://client.example/cb"}
		if err := c.SetAllowedGrantTypes(grants); err != nil {
			t.Fatal(err)
		}
		return c
	}
	cfg.SetClients([]*storage_models.Client{
		client("app", wicket.GrantTypesClientCredentials, wicket.AccessTokenTypeJwt),
		client("reference", wicket.GrantTypesClientCredentials, wicket.AccessTokenTypeReference),
		client("device", wicket.GrantTypesDeviceFlow, wicket.AccessTokenTypeJwt),
		client("web", wicket.GrantTypesCode, wicket.AccessTokenTypeJwt),
	})
	scope, resource := storage_models.NewApiScope(), storage_models.NewApiResource()
	scope.Name, resource.Name, resource.Scopes, resource.ApiSecrets = "api", "resource", []string{"api"}, secret
	cfg.SetApiScopes([]*storage_models.ApiScope{scope})
	cfg.SetApiResources([]*storage_models.ApiResource{resource})
	return root, cfg
}

// requireServes sends requests that use the stores of the host.
func requireServes(t *testing.T, root *Root) {
	t.Helper()
	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatal(err)
	}
	host := &keyServer{t: t, handler: srv.UseWicket()(http.NotFoundHandler())}
	for _, client := range []string{"app", "reference"} {
		status, body := host.send(http.MethodPost, "/connect/token", client, url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}})
		token, _ := body["access_token"].(string)
		if status != http.StatusOK || !host.active(token) {
			t.Errorf("token of %s: %d %v", client, status, body)
		}
	}
	if status, body := host.send(http.MethodPost, "/connect/deviceauthorization", "device", url.Values{"scope": {"api"}}); status != http.StatusOK {
		t.Errorf("device authorization: %d %v", status, body)
	}
	challenge := strings.Repeat("a", 43)
	if status, _ := host.send(http.MethodGet, "/connect/authorize?client_id=web&response_type=code&scope=api&code_challenge_method=S256&code_challenge="+
		challenge+"&redirect_uri="+url.QueryEscape("https://client.example/cb"), "", nil); status != http.StatusFound {
		t.Errorf("authorization: %d, want the login page", status)
	}
}

func TestFreezeRefusesNilValues(t *testing.T) {
	t.Parallel()

	for setter, setting := range nilSettings {
		for name, value := range map[string]any{"nil": nil, "nil pointer": setting.typed} {
			for _, fallback := range []bool{false, true} {
				for _, needed := range []bool{false, true} {
					if setting.use == nil && !needed {
						continue
					}
					t.Run(fmt.Sprintf("%s/%s/fallback %v/needed %v", setter, name, fallback, needed), func(t *testing.T) {
						t.Parallel()
						root, cfg := nilHost(t, fallback)
						if needed && setting.use != nil {
							cfg.SetReplayRegistry(replay.NewMemoryRegistry())
							setting.use(root, cfg)
						}
						setByName(cfg, setter, value)
						answer := setting.untyped
						if value != nil {
							answer = setting.pointer
						}
						want := answer(needed, fallback)
						if want == nilAccepted {
							cfg.Freeze()
							requireServes(t, root)
							return
						}
						text := panicText(t, cfg.Freeze)
						if want == nilRefused {
							if text != nilRefused+setter+"; pass a value, or leave the call out" {
								t.Errorf("panic text %q", text)
							}
						} else if !strings.Contains(text, want) {
							t.Errorf("panic text %q lacks %q", text, want)
						}
					})
				}
			}
		}
	}
}

// These need the session store without WicketOptions.ServerSideSessions.
func TestNilSessionStoreIsRefusedWhereSessionsAreRead(t *testing.T) {
	t.Parallel()

	refused := nilRefused + "SetSessionStore; pass a value, or leave the call out"
	t.Run("revocation on logout", func(t *testing.T) {
		t.Parallel()
		_, cfg := nilHost(t, false)
		cfg.SetRevokeOnlineRefreshTokensOnLogout(true)
		cfg.SetSessionStore(nil)
		if text := panicText(t, cfg.Freeze); text != refused {
			t.Errorf("panic text %q", text)
		}
	})
	t.Run("high security profile", func(t *testing.T) {
		t.Parallel()
		_, cfg := highSecurityRoot(t)
		cfg.SetLogger(discardFreezeLogger())
		cfg.EnableHighSecurityProfile()
		enableHighSecurityPrerequisites(cfg)
		cfg.SetSessionStore((*sessionpkg.MemoryStore)(nil))
		cfg.SetHandleStorage(storage.HandleStorageHashed)
		if text := panicText(t, cfg.Freeze); text != refused {
			t.Errorf("panic text %q", text)
		}
	})
	t.Run("options out of reach", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.SetLogger(discardFreezeLogger())
		cfg.SetHandleStorage(storage.HandleStorageHashed)
		injectMemoryStores(cfg)
		cfg.SetSessionStore(nil)
		if text := panicText(t, cfg.Freeze); text != refused {
			t.Errorf("panic text %q", text)
		}
	})
}

func TestFreezeNamesEveryNilOnce(t *testing.T) {
	t.Parallel()

	setAll := func(cfg *ServerConfig) {
		cfg.SetValidationKeysStores([]storage.ValidationKeysStore{nil, (*storage_memory.MemoryValidationKeysStore)(nil)})
		cfg.SetReplayRegistry(nil)
		cfg.SetRefreshTokenStore(nil)
		cfg.SetRefreshTokenStore((*storage_impl.RefreshTokenStore)(nil))
		cfg.SetDistributedCache(nil)
		cfg.SetPersistedGrantStore(nil)
	}
	_, cfg := nilHost(t, false)
	cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{"https://issuer.example"}})
	setAll(cfg)
	want := nilRefused + "SetPersistedGrantStore, SetRefreshTokenStore, SetDistributedCache, SetReplayRegistry, SetValidationKeysStores; pass a value, or leave the call out"
	if text := panicText(t, cfg.Freeze); text != want {
		t.Errorf("panic text %q, want %q", text, want)
	}

	t.Run("corrected", func(t *testing.T) {
		root, cfg := nilHost(t, false)
		cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{"https://issuer.example"}})
		setAll(cfg)
		injectMemoryStores(cfg)
		cfg.SetReplayRegistry(replay.NewMemoryRegistry())
		cfg.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore(nil)})
		cfg.Freeze()
		if root.ServerConfig().RefreshTokenStore() == nil {
			t.Error("no refresh token store")
		}
	})
	// Freeze does not call a provider, so a later one takes the nil back.
	t.Run("replaced by a provider", func(t *testing.T) {
		_, cfg := nilHost(t, false)
		cfg.SetDistributedCache(nil)
		config := reflect.ValueOf(cfg)
		for setter := range nilSettings {
			provider := config.MethodByName(setter + "Provider")
			if !provider.IsValid() || setter == "SetSigningCredentialStores" {
				continue
			}
			setByName(cfg, setter, nilSettings[setter].typed)
			provider.Call([]reflect.Value{reflect.MakeFunc(provider.Type().In(0), func([]reflect.Value) []reflect.Value {
				t.Errorf("Freeze called the provider of %s", setter)
				return []reflect.Value{reflect.Zero(provider.Type().In(0).Out(0))}
			})})
		}
		cfg.Freeze()
	})
	t.Run("after the choice of the handle storage", func(t *testing.T) {
		cfg := NewServerConfig()
		cfg.SetRefreshTokenStore(nil)
		if text := panicText(t, cfg.Freeze); !strings.HasPrefix(text, "handle storage not chosen") {
			t.Errorf("panic text %q", text)
		}
	})
}

// A nil map can be a working value of its type.
type mapHandler map[string]bool

func (m mapHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

func TestHoldsNil(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		value http.Handler
		want  bool
	}{
		"nil":          {nil, true},
		"nil pointer":  {(*http.ServeMux)(nil), true},
		"nil function": {http.HandlerFunc(nil), true},
		"nil map":      {mapHandler(nil), false},
		"pointer":      {http.NewServeMux(), false},
		"function":     {http.HandlerFunc(http.NotFound), false},
	} {
		if got := holdsNil(tc.value); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
