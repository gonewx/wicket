// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/netguard"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// ServerConfig stores host-provided runtime seams.
// input: setter values or providers -> behavior: read current configured seam -> output: seam value.
type ServerConfig struct {
	frozen                bool
	allowInMemoryFallback bool

	// unscopedTokenClaimsAllowed puts every claim of the user into every
	// token, see unscoped_token_claims.go.
	unscopedTokenClaimsAllowed bool

	// corsEnabled turns on cross-origin access; crossOriginAccess is what
	// Freeze builds for it, see cors.go.
	corsEnabled       bool
	crossOriginAccess *hosting.CrossOriginAccess
	// clientOrigins holds the origins of the static client list, see
	// client_origins.go.
	clientOrigins atomic.Pointer[clientOrigins]
	// staticClients is the store of the static client list, see
	// client_store.go.
	staticClients atomic.Pointer[staticClients]
	// extensions are the instances of the host that take part in requests,
	// see request_extensions.go.
	extensions requestExtensions

	// loginHintAsSubjectAllowed has the default CIBA user validator take the
	// login_hint for the subject, see backchannel_authentication_users.go.
	loginHintAsSubjectAllowed bool
	// backchannelAuthenticationDecisionsNotified declares that clients are
	// notified of CIBA decisions, see
	// DeclareBackchannelAuthenticationDecisionsNotified.
	backchannelAuthenticationDecisionsNotified bool

	// logger is read on every log call through the late-bound core logger
	// (see newServerConfigLogger), so it is stored atomically to let hosts call
	// SetLogger after NewRoot() without racing request handling.
	logger atomic.Pointer[slog.Logger]

	signingCredentialStoresProvider func() []storage.SigningCredentialStore
	validationKeysStoresProvider    func() []storage.ValidationKeysStore
	clientsProvider                 func() []*storage_models.Client
	identityScopesProvider          func() []*storage_models.IdentityResource
	apiResourcesProvider            func() []*storage_models.ApiResource
	apiScopesProvider               func() []*storage_models.ApiScope

	// clientStore is the host-injected client store, see SetClientStore. It
	// excludes clientsProvider.
	clientStore storage.ClientStore

	// Client registration store seam, see client_registration_store.go. It
	// also serves the client store seam and excludes clientStore and
	// clientsProvider. The seam is required exactly when
	// clientRegistrationDependentFeatures is non-empty.
	clientRegistrationStore             storage.ClientRegistrationStore
	clientRegistrationDependentFeatures []string

	// clientRegistrationHandlerFactory builds the client registration
	// endpoint handler, see client_registration.go. Dynamic client
	// registration is enabled exactly when it is set.
	clientRegistrationHandlerFactory ClientRegistrationHandlerFactory
	// clientRegistrationRefusesPrivateNetworkUris is the declaration of
	// RefuseClientRegistrationPrivateNetworkUris, see
	// client_registration.go.
	clientRegistrationRefusesPrivateNetworkUris bool

	authorizationParametersMessageStoreProvider   func() storage.AuthorizationParametersMessageStore
	persistedGrantStoreProvider                   func() storage.PersistedGrantStore
	deviceFlowStoreProvider                       func() storage.DeviceFlowStore
	backchannelAuthenticationRequestStoreProvider func() storage.BackchannelAuthenticationRequestStore

	authorizationCodeStoreProvider func() storage.AuthorizationCodeStore
	refreshTokenStoreProvider      func() storage.RefreshTokenStore
	referenceTokenStoreProvider    func() storage.ReferenceTokenStore
	userConsentStoreProvider       func() storage.UserConsentStore
	sessionStoreProvider           func() sessionpkg.Store
	distributedCacheProvider       func() services.DistributedCache
	recordStoreProvider            func() keymgmt.RecordStore
	// hostValues holds the values the setters without a provider were called
	// with, by the name of the setter, see nil_stores.go.
	hostValues map[string]any

	// requestLimits limits what the endpoints read, see request_limits.go.
	requestLimits hosting.RequestLimits

	authenticationHandlerProviders map[string]func(godi.Provider) auth.Handler

	// externalLogins are the logins added with AddGoogleLogin and the like, see
	// external_logins.go. externalLoginContainer is set by NewRoot.
	externalLogins         []*externalLogin
	externalLoginContainer *externalLoginContainer

	backchannelAuthenticationUserValidator          validators.BackchannelAuthenticationUserValidator
	resourceOwnerValidator                          validators.ResourceOwnerPasswordValidator
	profileProvider                                 func() services.ProfileService
	backChannelLogoutHttpClient                     *http.Client
	backchannelAuthenticationNotificationHttpClient *http.Client
	// jwtRequestUriHttpClient and jwtRequestUriPolicy fetch request objects
	// passed by reference, see request_uri.go.
	jwtRequestUriHttpClient *http.Client
	jwtRequestUriPolicy     services_impl.JwtRequestUriPolicy

	externalFailurePath string

	externalLoginSeeOtherRedirects bool

	// Replay registry seam, see replay_registry.go. The seam is required
	// exactly when replayDependentFeatures is non-empty.
	replayRegistryProvider              func() replay.Registry
	allowInMemoryReplayRegistryFallback bool
	replayDependentFeatures             []string

	privateKeyJwtOptions clientassertion.Options

	// DPoP options, see dpop.go. The enablement is recorded in
	// replayDependentFeatures.
	dpopOptions dpop.Options
	// dpopNonceKeys is the DPoP nonce key seam, see dpop_nonce.go. It is
	// required exactly when DPoP is enabled with RequireNonce.
	dpopNonceKeys dpop.NonceKeySource
	// dpopExternalBaseUrl is the trusted external base URL of the DPoP htu
	// claim, see dpop_external_base.go; "" leaves it unset.
	dpopExternalBaseUrl string

	// Mutual TLS client authentication, see client_certificate.go.
	clientCertificateEnabled bool
	clientCertificateOptions clientcert.Options
	clientCertificateSource  clientcert.CertificateSource

	// Hardening options, see hardening.go.
	asymmetricRequestObjectsRequired        bool
	clientCredentialsAuthenticationRequired bool

	// requestedAcrRequired enforces the requested acr_values, see
	// requested_acr.go.
	requestedAcrRequired bool

	// refreshTokenConsumption is what happens to a redeemed one-time
	// refresh token, see refresh_token_consumption.go.
	refreshTokenConsumption services.RefreshTokenConsumption

	// handleStorage chooses the keys handles are stored under, see
	// handle_storage.go.
	handleStorage       storage.HandleStorage
	handleStorageChosen bool

	// sessionGrantRevocation revokes the grants of a browser session once
	// another subject signs in on it, see session_grant_revocation.go.
	sessionGrantRevocation bool
	// sessionCookieDataProtectionProvider protects the session cookie
	// while sessionGrantRevocation is set, see session_grant_revocation.go.
	sessionCookieDataProtectionProvider dp.DataProtectionProvider
	// onlineRefreshTokenRevocationOnLogout revokes the online refresh
	// tokens of a browser session when it logs out, see
	// online_refresh_token_revocation.go.
	onlineRefreshTokenRevocationOnLogout bool

	// accountCreationUrl is the host's account creation page, see
	// account_creation.go. Empty means account creation is not offered.
	accountCreationUrl string

	// loginReceiptProcessKey authenticates login receipts of a server
	// without signing credentials, see login_receipt_key.go.
	loginReceiptProcessKeyOnce  sync.Once
	loginReceiptProcessKeyValue []byte

	// Pushed authorization seams, see pushed_authorization.go. Both are
	// required exactly when pushedAuthorizationEnabled is set.
	pushedAuthorizationEnabled                bool
	pushedAuthorizationRequestStoreProvider   func() storage.PushedAuthorizationRequestStore
	pushedAuthorizationRequestStoreOnce       sync.Once
	pushedAuthorizationRequestStore           storage.PushedAuthorizationRequestStore
	pushedAuthorizationDataProtectionProvider dp.DataProtectionProvider
	pushedAuthorizationOptions                pushedauth.Options
	pushedAuthorizationProtectorOnce          sync.Once
	pushedAuthorizationProtector              dp.DataProtector
	pushedAuthorizationProtectorErr           error

	// High security profile, see high_security_profile.go. The bound
	// options are the materialized WicketOptions values Freeze applies the
	// profile to.
	highSecurityProfileEnabled   bool
	highSecurityProfileOptionsMu sync.Mutex
	highSecurityProfileOptions   []*config_options.WicketOptions
	// highSecurityProfileRequestSkews holds what Freeze changed of
	// WicketOptions.JwtRequestClockSkew.
	highSecurityProfileRequestSkews []clockSkewChange
	// withheldSigningAlgorithms holds the algorithms for which a signing
	// credential was refused and logged, see key_material_assembly.go.
	withheldSigningAlgorithms sync.Map
	// withheldKeys holds the keys that were found unusable and logged, see
	// signing_keys.go.
	withheldKeys withheldKeys
	// discoveryWarnings holds what was logged about the discovery document,
	// which is made for every request.
	discoveryWarnings repeatedWarnings

	// Data protection of the container's dp.DataProtectionProvider binding,
	// see data_protection.go. Freeze resolves the declaration and the key
	// into dataProtectionActive, which the late-bound binding reads on every
	// Protect and Unprotect call.
	dataProtectionDeclared bool
	dataProtectionKey      []byte
	dataProtectionActive   atomic.Pointer[services_impl.AEADDataProtectionProvider]

	// Automatic signing key management, see key_management.go. The container
	// registers the seams while it is built; Freeze publishes the result.
	keyManagementSeams  *keyManagementSeams
	keyManagementActive atomic.Pointer[resolvedKeyManagement]
}

func NewServerConfig() *ServerConfig {
	return &ServerConfig{}
}

// storeSeamCategory says what Freeze demands of a store seam the host did not
// inject.
type storeSeamCategory int

const (
	// storeSeamRequired must be injected unless the host declared the
	// in-memory fallback with AllowInMemoryFallback.
	storeSeamRequired storeSeamCategory = iota
	// storeSeamOptional may stay uninjected; the assembly then runs without a
	// store or on a fixed in-memory implementation, and Freeze logs a warning.
	storeSeamOptional
	// storeSeamFeatureRequired must be injected while its condition holds,
	// unless the host declared that seam's own fallback. AllowInMemoryFallback
	// does not exempt it.
	storeSeamFeatureRequired
)

func (c storeSeamCategory) String() string {
	switch c {
	case storeSeamRequired:
		return "required"
	case storeSeamOptional:
		return "optional"
	case storeSeamFeatureRequired:
		return "feature-required"
	default:
		return fmt.Sprintf("storeSeamCategory(%d)", int(c))
	}
}

// storeSeam describes one store injection seam for the assembly-time
// validation in Freeze.
//
// The authorization parameters message store seam is special: it is read
// directly by the ReturnUrlParser factory (no container wrapper, di/
// lifecycle.go covers the ten required seams), so its lifecycle belongs to the
// host — the host that injected the store owns closing it, and the container
// never releases it. The same holds for an injected client store, for an
// injected client registration store and for an injected pushed
// authorization request store.
type storeSeam struct {
	name     string
	category storeSeamCategory
	injected func() bool
	// condition and fallbackDeclared apply to storeSeamFeatureRequired only:
	// the seam is demanded while condition reports true, and fallbackDeclared
	// reports the host's per-seam fallback declaration.
	condition        func() bool
	fallbackDeclared func() bool
}

// storeSeams enumerates every store seam the composition root validates.
func (c *ServerConfig) storeSeams() []storeSeam {
	return []storeSeam{
		{name: "authorization parameters message store", category: storeSeamOptional, injected: func() bool { return c.authorizationParametersMessageStoreProvider != nil }},
		{name: "persisted grant store", injected: func() bool { return c.persistedGrantStoreProvider != nil }},
		{name: "device flow store", injected: func() bool { return c.deviceFlowStoreProvider != nil }},
		{name: "backchannel authentication request store", injected: func() bool { return c.backchannelAuthenticationRequestStoreProvider != nil }},
		{name: "authorization code store", injected: func() bool { return c.authorizationCodeStoreProvider != nil }},
		{name: "refresh token store", injected: func() bool { return c.refreshTokenStoreProvider != nil }},
		{name: "reference token store", injected: func() bool { return c.referenceTokenStoreProvider != nil }},
		{name: "user consent store", injected: func() bool { return c.userConsentStoreProvider != nil }},
		{name: "session store", injected: func() bool { return c.sessionStoreProvider != nil }},
		{name: "distributed cache", injected: func() bool { return c.distributedCacheProvider != nil }},
		{name: "key record store", injected: func() bool { return c.recordStoreProvider != nil }},
		{name: "client store", category: storeSeamOptional, injected: func() bool { return c.ClientStore() != nil }},
		{
			name:      clientRegistrationStoreSeamName,
			category:  storeSeamFeatureRequired,
			injected:  func() bool { return c.clientRegistrationStore != nil },
			condition: c.clientRegistrationStoreRequired,
		},
		{
			name:      pushedAuthorizationRequestStoreSeamName,
			category:  storeSeamFeatureRequired,
			injected:  func() bool { return c.pushedAuthorizationRequestStoreProvider != nil },
			condition: c.pushedAuthorizationRequired,
		},
		{
			name:      pushedAuthorizationDataProtectionSeamName,
			category:  storeSeamFeatureRequired,
			injected:  func() bool { return c.pushedAuthorizationDataProtectionProvider != nil },
			condition: c.pushedAuthorizationRequired,
		},
		{
			name:      sessionCookieDataProtectionSeamName,
			category:  storeSeamFeatureRequired,
			injected:  func() bool { return c.sessionCookieDataProtectionProvider != nil },
			condition: c.RevokeGrantsOnSessionSubjectChange,
		},
		{
			name:      dpopNonceKeySeamName,
			category:  storeSeamFeatureRequired,
			injected:  func() bool { return c.dpopNonceKeys != nil },
			condition: c.dpopNonceRequired,
		},
	}
}

// validateStoreSeams applies each seam's category to the host's injections.
// It panics on the first unmet seam and logs one warning per uninjected
// optional seam when logger is non-nil.
func validateStoreSeams(seams []storeSeam, allowInMemoryFallback bool, logger *slog.Logger) {
	for _, seam := range seams {
		if seam.injected() {
			continue
		}
		switch seam.category {
		case storeSeamOptional:
			if logger != nil {
				logger.Warn("optional store seam not injected by host", slog.String("seam", seam.name))
			}
		case storeSeamFeatureRequired:
			if seam.condition == nil {
				panic(fmt.Sprintf("store seam %q is feature-required but declares no condition", seam.name))
			}
			if !seam.condition() {
				continue
			}
			if seam.fallbackDeclared != nil && seam.fallbackDeclared() {
				continue
			}
			panic(fmt.Sprintf("store seam %q is required by an enabled feature, not injected by host and its fallback not declared", seam.name))
		default:
			if allowInMemoryFallback {
				continue
			}
			panic(fmt.Sprintf("store seam %q not injected by host and in-memory fallback not declared", seam.name))
		}
	}
}

// requireClientStoreSeam checks an injected client store: it excludes the
// static client list, and it must answer CORS origin lookups from the same
// data it serves clients from. An injected client registration store is held
// to the same rules and also excludes SetClientStore.
func (c *ServerConfig) requireClientStoreSeam() {
	c.requireClientRegistrationStoreSeam()
	if c.clientStore == nil {
		return
	}
	if c.clientsProvider != nil {
		panic("client store injected by host together with SetClients or SetClientsProvider; use one of them")
	}
	if _, ok := c.clientStore.(storage.ClientOriginLookup); !ok {
		panic(fmt.Sprintf("client store injected by host (%T) does not implement storage.ClientOriginLookup, which CORS decisions require", c.clientStore))
	}
}

// AllowInMemoryFallback declares that the host accepts the in-memory fallback
// implementations for store seams it did not inject. Development hosts call it
// before Freeze; production assembly must inject every store instead.
func (c *ServerConfig) AllowInMemoryFallback() {
	c.mustBeMutable("AllowInMemoryFallback")
	c.allowInMemoryFallback = true
}

// defaultLogger is the logger Freeze reports store seam warnings and the data
// protection random key warning to while the host set none with SetLogger. It
// is the same source as the fallback of the core logger (see
// newServerConfigLogger); tests may replace it.
var defaultLogger = server.DefaultLogger

// mustBeMutable panics with "<name> must not be called after Freeze" once the
// configuration is frozen. Every exported mutator except SetLogger calls it
// first, so a setting made after Freeze, which would no longer be validated,
// fails loudly instead of being accepted silently.
func (c *ServerConfig) mustBeMutable(name string) {
	if c.frozen {
		panic(name + " must not be called after Freeze")
	}
}

// Freeze validates the configuration and freezes it: every exported mutator
// except SetLogger panics afterwards. Warnings about optional store seams the
// host did not inject, and the warning that data protection is off or runs on
// a random key, go to the logger set by SetLogger, or to the default logger
// (server.DefaultLogger()) when none is set. These warnings are logged only
// while Freeze runs: a host that wants them in its own logger must call
// SetLogger before Freeze.
//
// Freeze also checks the logins added with AddGoogleLogin, AddFacebookLogin and
// AddOAuthLogin, and registers their schemes.
//
// Freeze reads WicketOptions.KeyManagement once and copies it; changes made
// afterwards have no effect. When Freeze panics, automatic key management stays
// off; a host may correct the options and call Freeze again, while the setters
// of ServerConfig keep panicking.
//
// Unless automatic key management is enabled, Freeze reads every signing
// credential store of the host once, all at the same time, and panics when a
// credential cannot sign with its algorithm or a store in the list is nil. A
// store that cannot be read or has not answered after five seconds is a warning
// only; with the high security profile Freeze waits 30 seconds and then panics.
//
// Freeze also panics with the name of every setter that was given a nil store a
// request would panic on. A nil pointer in an interface counts as nil and is not
// replaced by a fallback.
func (c *ServerConfig) Freeze() {
	c.frozen = true
	c.requireUserInteractionUrls()
	// Before the other store checks: a host that updates has to see this
	// one first.
	c.requireHandleStorage()
	// Data protection resolves before the seam checks: they accept the
	// container binding only once its AEAD provider is published.
	c.resolveDataProtection()
	// The key protection check needs the data protection in effect, and the
	// profile judges the algorithms of the resolved key management.
	keyManagement := c.resolveKeyManagement()
	credentials := c.requireUsableSigningCredentials(keyManagement.config)
	c.requireHighSecurityProfile(keyManagement.config, credentials)
	c.requirePrivateKeyJwtOptions()
	c.requireDPoPOptions()
	c.requireDPoPNonceKeySeam()
	c.enableCIBARequestObjectReplay()
	// The features that need a store are known now.
	c.requireNoNilStores(keyManagement.config)
	c.requireReplayRegistrySeam()
	c.requireClientStoreSeam()
	c.requireClientInitiateLoginUris()
	c.requirePushedAuthorizationDataProtectionSeam()
	c.requireSessionCookieDataProtectionSeam()
	c.buildCrossOriginAccess()
	logger := c.Logger()
	if logger == nil {
		logger = defaultLogger()
	}
	validateStoreSeams(c.storeSeams(), c.allowInMemoryFallback, logger)
	c.requireExternalLogins(logger)
	c.warnIncompleteAssembly(logger, keyManagement.config.Enabled)
	c.warnHandleStorage(logger)
	c.warnKeyManagement(keyManagement, logger)
	c.warnSigningAlgorithms(logger, keyManagement.config, credentials)
	c.warnClientAuthentication(logger)
	c.warnInvalidClients(logger)
	c.warnUnscopedTokenClaims(logger)
	c.warnCheckSessionState(logger)
	c.warnCorsOrigins(logger)
	c.warnOptionsWithoutEffect(logger)
	c.reportClientClaims(logger)
	c.warnTokensWithoutAudience(logger)
	c.warnBackchannelAuthenticationUsers(logger)
	c.warnBackchannelAuthenticationDelivery(logger)
	c.warnJwtRequestUriClient(logger)
	c.publishKeyManagement(keyManagement)
}

func (c *ServerConfig) Frozen() bool {
	return c != nil && c.frozen
}

// SetLogger sets the logger behind the core *slog.Logger singleton. Unlike the
// other setters, which panic after Freeze, it may be called after NewRoot() or
// Freeze() and concurrently with request handling: the core logger resolves
// it on every log call. Setting a logger after Freeze does not replay the
// warnings Freeze has already logged; to receive them, set it before Freeze.
// SetLogger(nil) reverts to the default logger (server.DefaultLogger()).
func (c *ServerConfig) SetLogger(logger *slog.Logger) {
	c.logger.Store(logger)
}

// Logger returns the logger set by SetLogger, or nil when none is set (or c is
// nil). It is safe for concurrent use with SetLogger.
func (c *ServerConfig) Logger() *slog.Logger {
	if c == nil {
		return nil
	}
	return c.logger.Load()
}

func (c *ServerConfig) SetSigningCredentialStoresProvider(provider func() []storage.SigningCredentialStore) {
	c.mustBeMutable("SetSigningCredentialStoresProvider")
	c.signingCredentialStoresProvider = provider
}

// SetSigningCredentialStores injects the signing credentials of the host. The
// first credential signs whatever no algorithm list applies to; the others
// serve clients and API resources whose lists the first one does not satisfy.
func (c *ServerConfig) SetSigningCredentialStores(stores []storage.SigningCredentialStore) {
	c.mustBeMutable("SetSigningCredentialStores")
	c.SetSigningCredentialStoresProvider(func() []storage.SigningCredentialStore { return stores })
}

func (c *ServerConfig) SigningCredentialStores() []storage.SigningCredentialStore {
	if c == nil || c.signingCredentialStoresProvider == nil {
		return nil
	}
	return c.signingCredentialStoresProvider()
}

func (c *ServerConfig) SetValidationKeysStoresProvider(provider func() []storage.ValidationKeysStore) {
	c.mustBeMutable("SetValidationKeysStoresProvider")
	c.forgetHostValue("SetValidationKeysStores")
	c.validationKeysStoresProvider = provider
}

func (c *ServerConfig) SetValidationKeysStores(stores []storage.ValidationKeysStore) {
	c.mustBeMutable("SetValidationKeysStores")
	c.SetValidationKeysStoresProvider(func() []storage.ValidationKeysStore { return stores })
	c.setHostValue("SetValidationKeysStores", stores)
}

func (c *ServerConfig) ValidationKeysStores() []storage.ValidationKeysStore {
	if c == nil || c.validationKeysStoresProvider == nil {
		return nil
	}
	return c.validationKeysStoresProvider()
}

// SetClientsProvider sets the function that returns the static client list. It
// is called several times per request, from concurrent requests. The list is
// indexed once per slice: when anything changes while the server runs, return
// another slice, with new objects for the clients that changed. Changing a
// slice or a client in use is not supported: a client put into the slice, moved
// within it or given another id in place is not found. Return the same slice
// until something changes, since every other one is indexed anew.
func (c *ServerConfig) SetClientsProvider(provider func() []*storage_models.Client) {
	c.mustBeMutable("SetClientsProvider")
	c.clientsProvider = provider
}

// SetClients sets the static client list. Neither the slice nor its clients may
// be changed afterwards; see SetClientsProvider for a list that changes.
func (c *ServerConfig) SetClients(clients []*storage_models.Client) {
	c.mustBeMutable("SetClients")
	c.SetClientsProvider(func() []*storage_models.Client { return clients })
}

func (c *ServerConfig) Clients() []*storage_models.Client {
	if c == nil || c.clientsProvider == nil {
		return nil
	}
	return c.clientsProvider()
}

// SetClientStore injects the host's client store. The container always wraps
// it in the configuration-validating decorator, so every read path sees only
// clients whose configuration passes validation. The value must also
// implement storage.ClientOriginLookup, which CORS decisions read, and it
// excludes SetClients, SetClientsProvider and SetClientRegistrationStore;
// Freeze enforces both.
func (c *ServerConfig) SetClientStore(store storage.ClientStore) {
	c.mustBeMutable("SetClientStore")
	c.clientStore = store
}

// ClientStore returns the host-injected client store: the value of
// SetClientStore, or the value of SetClientRegistrationStore when only that
// one was injected. It returns nil when the host feeds clients through
// SetClients or SetClientsProvider.
func (c *ServerConfig) ClientStore() storage.ClientStore {
	if c == nil {
		return nil
	}
	if c.clientStore != nil {
		return c.clientStore
	}
	if c.clientRegistrationStore != nil {
		return c.clientRegistrationStore
	}
	return nil
}

func (c *ServerConfig) SetIdentityScopesProvider(provider func() []*storage_models.IdentityResource) {
	c.mustBeMutable("SetIdentityScopesProvider")
	c.identityScopesProvider = provider
}

func (c *ServerConfig) SetIdentityScopes(scopes []*storage_models.IdentityResource) {
	c.mustBeMutable("SetIdentityScopes")
	c.SetIdentityScopesProvider(func() []*storage_models.IdentityResource { return scopes })
}

func (c *ServerConfig) IdentityScopes() []*storage_models.IdentityResource {
	if c == nil || c.identityScopesProvider == nil {
		return nil
	}
	return c.identityScopesProvider()
}

func (c *ServerConfig) SetApiResourcesProvider(provider func() []*storage_models.ApiResource) {
	c.mustBeMutable("SetApiResourcesProvider")
	c.apiResourcesProvider = provider
}

func (c *ServerConfig) SetApiResources(resources []*storage_models.ApiResource) {
	c.mustBeMutable("SetApiResources")
	c.SetApiResourcesProvider(func() []*storage_models.ApiResource { return resources })
}

func (c *ServerConfig) ApiResources() []*storage_models.ApiResource {
	if c == nil || c.apiResourcesProvider == nil {
		return nil
	}
	return c.apiResourcesProvider()
}

func (c *ServerConfig) SetApiScopesProvider(provider func() []*storage_models.ApiScope) {
	c.mustBeMutable("SetApiScopesProvider")
	c.apiScopesProvider = provider
}

func (c *ServerConfig) SetApiScopes(scopes []*storage_models.ApiScope) {
	c.mustBeMutable("SetApiScopes")
	c.SetApiScopesProvider(func() []*storage_models.ApiScope { return scopes })
}

func (c *ServerConfig) ApiScopes() []*storage_models.ApiScope {
	if c == nil || c.apiScopesProvider == nil {
		return nil
	}
	return c.apiScopesProvider()
}

// SetAuthorizationParametersMessageStoreProvider installs the source of the
// authorization parameters store. It is called several times per request and
// should return one shared store, or one holding nothing that has to be
// released: wicket closes no store it returns, neither at the end of a request
// nor in Root.Close.
func (c *ServerConfig) SetAuthorizationParametersMessageStoreProvider(provider func() storage.AuthorizationParametersMessageStore) {
	c.mustBeMutable("SetAuthorizationParametersMessageStoreProvider")
	c.forgetHostValue("SetAuthorizationParametersMessageStore")
	c.authorizationParametersMessageStoreProvider = provider
}

func (c *ServerConfig) SetAuthorizationParametersMessageStore(store storage.AuthorizationParametersMessageStore) {
	c.mustBeMutable("SetAuthorizationParametersMessageStore")
	c.SetAuthorizationParametersMessageStoreProvider(func() storage.AuthorizationParametersMessageStore { return store })
	c.setHostValue("SetAuthorizationParametersMessageStore", store)
}

func (c *ServerConfig) AuthorizationParametersMessageStore() storage.AuthorizationParametersMessageStore {
	if c == nil || c.authorizationParametersMessageStoreProvider == nil {
		return nil
	}
	store := c.authorizationParametersMessageStoreProvider()
	if closable(store) {
		return hostAuthorizationParametersMessageStore{store}
	}
	return store
}

func (c *ServerConfig) SetPersistedGrantStoreProvider(provider func() storage.PersistedGrantStore) {
	c.mustBeMutable("SetPersistedGrantStoreProvider")
	c.forgetHostValue("SetPersistedGrantStore")
	c.persistedGrantStoreProvider = provider
}

func (c *ServerConfig) SetPersistedGrantStore(store storage.PersistedGrantStore) {
	c.mustBeMutable("SetPersistedGrantStore")
	c.SetPersistedGrantStoreProvider(func() storage.PersistedGrantStore { return store })
	c.setHostValue("SetPersistedGrantStore", store)
}

func (c *ServerConfig) PersistedGrantStore() storage.PersistedGrantStore {
	if c == nil || c.persistedGrantStoreProvider == nil {
		return nil
	}
	return c.persistedGrantStoreProvider()
}

func (c *ServerConfig) SetDeviceFlowStoreProvider(provider func() storage.DeviceFlowStore) {
	c.mustBeMutable("SetDeviceFlowStoreProvider")
	c.forgetHostValue("SetDeviceFlowStore")
	c.deviceFlowStoreProvider = provider
}

func (c *ServerConfig) SetDeviceFlowStore(store storage.DeviceFlowStore) {
	c.mustBeMutable("SetDeviceFlowStore")
	c.SetDeviceFlowStoreProvider(func() storage.DeviceFlowStore { return store })
	c.setHostValue("SetDeviceFlowStore", store)
}

func (c *ServerConfig) DeviceFlowStore() storage.DeviceFlowStore {
	if c == nil || c.deviceFlowStoreProvider == nil {
		return nil
	}
	return c.deviceFlowStoreProvider()
}

func (c *ServerConfig) SetBackchannelAuthenticationRequestStoreProvider(provider func() storage.BackchannelAuthenticationRequestStore) {
	c.mustBeMutable("SetBackchannelAuthenticationRequestStoreProvider")
	c.forgetHostValue("SetBackchannelAuthenticationRequestStore")
	c.backchannelAuthenticationRequestStoreProvider = provider
}

func (c *ServerConfig) SetBackchannelAuthenticationRequestStore(store storage.BackchannelAuthenticationRequestStore) {
	c.mustBeMutable("SetBackchannelAuthenticationRequestStore")
	c.SetBackchannelAuthenticationRequestStoreProvider(func() storage.BackchannelAuthenticationRequestStore { return store })
	c.setHostValue("SetBackchannelAuthenticationRequestStore", store)
}

func (c *ServerConfig) BackchannelAuthenticationRequestStore() storage.BackchannelAuthenticationRequestStore {
	if c == nil || c.backchannelAuthenticationRequestStoreProvider == nil {
		return nil
	}
	return c.backchannelAuthenticationRequestStoreProvider()
}

func (c *ServerConfig) SetAuthorizationCodeStoreProvider(provider func() storage.AuthorizationCodeStore) {
	c.mustBeMutable("SetAuthorizationCodeStoreProvider")
	c.forgetHostValue("SetAuthorizationCodeStore")
	c.authorizationCodeStoreProvider = provider
}

func (c *ServerConfig) SetAuthorizationCodeStore(store storage.AuthorizationCodeStore) {
	c.mustBeMutable("SetAuthorizationCodeStore")
	c.SetAuthorizationCodeStoreProvider(func() storage.AuthorizationCodeStore { return store })
	c.setHostValue("SetAuthorizationCodeStore", store)
}

func (c *ServerConfig) AuthorizationCodeStore() storage.AuthorizationCodeStore {
	if c == nil || c.authorizationCodeStoreProvider == nil {
		return nil
	}
	return c.authorizationCodeStoreProvider()
}

func (c *ServerConfig) SetRefreshTokenStoreProvider(provider func() storage.RefreshTokenStore) {
	c.mustBeMutable("SetRefreshTokenStoreProvider")
	c.forgetHostValue("SetRefreshTokenStore")
	c.refreshTokenStoreProvider = provider
}

func (c *ServerConfig) SetRefreshTokenStore(store storage.RefreshTokenStore) {
	c.mustBeMutable("SetRefreshTokenStore")
	c.SetRefreshTokenStoreProvider(func() storage.RefreshTokenStore { return store })
	c.setHostValue("SetRefreshTokenStore", store)
}

func (c *ServerConfig) RefreshTokenStore() storage.RefreshTokenStore {
	if c == nil || c.refreshTokenStoreProvider == nil {
		return nil
	}
	return c.refreshTokenStoreProvider()
}

func (c *ServerConfig) SetReferenceTokenStoreProvider(provider func() storage.ReferenceTokenStore) {
	c.mustBeMutable("SetReferenceTokenStoreProvider")
	c.forgetHostValue("SetReferenceTokenStore")
	c.referenceTokenStoreProvider = provider
}

func (c *ServerConfig) SetReferenceTokenStore(store storage.ReferenceTokenStore) {
	c.mustBeMutable("SetReferenceTokenStore")
	c.SetReferenceTokenStoreProvider(func() storage.ReferenceTokenStore { return store })
	c.setHostValue("SetReferenceTokenStore", store)
}

func (c *ServerConfig) ReferenceTokenStore() storage.ReferenceTokenStore {
	if c == nil || c.referenceTokenStoreProvider == nil {
		return nil
	}
	return c.referenceTokenStoreProvider()
}

func (c *ServerConfig) SetUserConsentStoreProvider(provider func() storage.UserConsentStore) {
	c.mustBeMutable("SetUserConsentStoreProvider")
	c.forgetHostValue("SetUserConsentStore")
	c.userConsentStoreProvider = provider
}

func (c *ServerConfig) SetUserConsentStore(store storage.UserConsentStore) {
	c.mustBeMutable("SetUserConsentStore")
	c.SetUserConsentStoreProvider(func() storage.UserConsentStore { return store })
	c.setHostValue("SetUserConsentStore", store)
}

func (c *ServerConfig) UserConsentStore() storage.UserConsentStore {
	if c == nil || c.userConsentStoreProvider == nil {
		return nil
	}
	return c.userConsentStoreProvider()
}

func (c *ServerConfig) SetSessionStoreProvider(provider func() sessionpkg.Store) {
	c.mustBeMutable("SetSessionStoreProvider")
	c.forgetHostValue("SetSessionStore")
	c.sessionStoreProvider = provider
}

func (c *ServerConfig) SetSessionStore(store sessionpkg.Store) {
	c.mustBeMutable("SetSessionStore")
	c.SetSessionStoreProvider(func() sessionpkg.Store { return store })
	c.setHostValue("SetSessionStore", store)
}

func (c *ServerConfig) SessionStore() sessionpkg.Store {
	if c == nil || c.sessionStoreProvider == nil {
		return nil
	}
	return c.sessionStoreProvider()
}

func (c *ServerConfig) SetDistributedCacheProvider(provider func() services.DistributedCache) {
	c.mustBeMutable("SetDistributedCacheProvider")
	c.forgetHostValue("SetDistributedCache")
	c.distributedCacheProvider = provider
}

func (c *ServerConfig) SetDistributedCache(cache services.DistributedCache) {
	c.mustBeMutable("SetDistributedCache")
	c.SetDistributedCacheProvider(func() services.DistributedCache { return cache })
	c.setHostValue("SetDistributedCache", cache)
}

func (c *ServerConfig) DistributedCache() services.DistributedCache {
	if c == nil || c.distributedCacheProvider == nil {
		return nil
	}
	return c.distributedCacheProvider()
}

func (c *ServerConfig) SetRecordStoreProvider(provider func() keymgmt.RecordStore) {
	c.mustBeMutable("SetRecordStoreProvider")
	c.forgetHostValue("SetRecordStore")
	c.recordStoreProvider = provider
}

func (c *ServerConfig) SetRecordStore(store keymgmt.RecordStore) {
	c.mustBeMutable("SetRecordStore")
	c.SetRecordStoreProvider(func() keymgmt.RecordStore { return store })
	c.setHostValue("SetRecordStore", store)
}

func (c *ServerConfig) RecordStore() keymgmt.RecordStore {
	if c == nil || c.recordStoreProvider == nil {
		return nil
	}
	return c.recordStoreProvider()
}

func (c *ServerConfig) SetBackchannelAuthenticationUserValidator(validator validators.BackchannelAuthenticationUserValidator) {
	c.mustBeMutable("SetBackchannelAuthenticationUserValidator")
	c.backchannelAuthenticationUserValidator = validator
}

func (c *ServerConfig) BackchannelAuthenticationUserValidator() validators.BackchannelAuthenticationUserValidator {
	if c == nil {
		return nil
	}
	if closable(c.backchannelAuthenticationUserValidator) {
		return hostBackchannelAuthenticationUserValidator{c.backchannelAuthenticationUserValidator}
	}
	return c.backchannelAuthenticationUserValidator
}

// SetResourceOwnerValidator sets the validator of the password grant, which is
// not supported without one. The validator refuses a request by leaving the
// refusal the result starts with, by setting Result.Error, or by returning an
// error, which counts before the result. The client receives the
// wicket.TokenErrors value the error is or wraps, and invalid_grant for any
// other error, whose type is logged. A validators.ErrUnavailable in either place
// is no refusal: the endpoint answers 500, and Result.Description is dropped. The
// text of the error is neither sent nor logged; the Result.Description of a
// refusal is both, as it is.
//
// The validator is used by concurrent requests and is never closed by the
// server. It panics after Freeze.
func (c *ServerConfig) SetResourceOwnerValidator(validator validators.ResourceOwnerPasswordValidator) {
	c.mustBeMutable("SetResourceOwnerValidator")
	c.resourceOwnerValidator = validator
}

// ResourceOwnerValidator returns the validator of the host behind a type that
// checks its answer and has no method to close it, or nil without one. The
// built-in validator that supports no password is returned as it is: discovery
// recognises it by its type.
func (c *ServerConfig) ResourceOwnerValidator() validators.ResourceOwnerPasswordValidator {
	if c == nil || c.resourceOwnerValidator == nil {
		return nil
	}
	if unsupported, ok := c.resourceOwnerValidator.(*validators_impl.NotSupportedResourceOwnerPasswordValidator); ok {
		return unsupported
	}
	return hostResourceOwnerPasswordValidator{c.resourceOwnerValidator, newServerConfigLogger(c, server.DefaultLogger())}
}

// SetAuthenticationHandlerProvider installs a host-provided factory for the
// authentication handler keyed by the given scheme name. The composition root
// consults this seam before its own registration for the scheme; a nil factory
// result falls back to that registration. It is the extension point for the
// cookie schemes wicket.DefaultCookieAuthenticationScheme and
// wicket.ExternalCookieAuthenticationScheme, for which wicket ships no handler
// and falls back to an unsupported handler; for the Google, Facebook and JWT
// bearer schemes it overrides the built-in handler. No other scheme name
// consults it. The scheme must also be registered with the scheme provider
// (AddScheme), or no handler is resolved for it.
//
// The factory has to return a new handler every time, because a handler holds
// the request it was initialized with. A handler with a Close method is closed
// after the request was served. Keep resources shared by requests, such as a
// connection pool, in a named field and do not close them there: embedding one
// promotes its Close method, and the first request then closes it for all.
func (c *ServerConfig) SetAuthenticationHandlerProvider(scheme string, provider func(godi.Provider) auth.Handler) {
	c.mustBeMutable("SetAuthenticationHandlerProvider")
	if c.authenticationHandlerProviders == nil {
		c.authenticationHandlerProviders = map[string]func(godi.Provider) auth.Handler{}
	}
	c.authenticationHandlerProviders[scheme] = provider
}

func (c *ServerConfig) AuthenticationHandlerProvider(scheme string) func(godi.Provider) auth.Handler {
	if c == nil {
		return nil
	}
	return c.authenticationHandlerProviders[scheme]
}

// SetProfileProvider installs the source of the profile service. It is called
// several times per request and should return one shared service, or one
// holding nothing that has to be released: wicket closes no service it
// returns, neither at the end of a request nor in Root.Close.
func (c *ServerConfig) SetProfileProvider(provider func() services.ProfileService) {
	c.mustBeMutable("SetProfileProvider")
	c.profileProvider = provider
}

func (c *ServerConfig) ProfileProvider() func() services.ProfileService {
	if c == nil {
		return nil
	}
	if c.profileProvider == nil {
		return nil
	}
	return func() services.ProfileService {
		service := c.profileProvider()
		if closable(service) {
			return hostProfileService{service}
		}
		return service
	}
}

// SetBackChannelLogoutHttpClient injects the client used to post back-channel
// logout tokens. The client itself is not modified: the back-channel logout
// poster shallow-copies it at construction and forces the copy's CheckRedirect
// to return http.ErrUseLastResponse, so redirects are never followed and a
// CheckRedirect set by the host is ignored.
func (c *ServerConfig) SetBackChannelLogoutHttpClient(client *http.Client) {
	c.mustBeMutable("SetBackChannelLogoutHttpClient")
	c.backChannelLogoutHttpClient = client
}

// BackChannelLogoutHttpClient returns the host-provided client unchanged, or,
// when the host provided none, a default client with a bounded timeout that
// does not follow redirects. Either way the back-channel logout poster
// shallow-copies the returned client at construction and forces the copy's
// CheckRedirect to return http.ErrUseLastResponse (a host CheckRedirect is
// ignored, the host's object is not modified), so a logout token is never
// forwarded to a location other than the pre-registered logout URI.
func (c *ServerConfig) BackChannelLogoutHttpClient() *http.Client {
	if c == nil {
		return nil
	}
	if c.backChannelLogoutHttpClient != nil {
		return c.backChannelLogoutHttpClient
	}
	client := newDefaultBackChannelLogoutHttpClient()
	if c.ClientRegistrationOutboundFilteringEnabled() {
		client.Transport = guardedOutboundTransport()
	}
	return client
}

// guardedOutboundTransport is the one transport the default back-channel
// logout client and the default CIBA notification client share while outbound
// filtering is in force: it refuses non-public addresses and uses no proxy, see
// package netguard.
var guardedOutboundTransport = sync.OnceValue(func() http.RoundTripper {
	return netguard.NewTransport()
})

func newDefaultBackChannelLogoutHttpClient() *http.Client {
	return &http.Client{
		Timeout: services_impl.BackChannelLogoutTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// SetBackchannelAuthenticationNotificationHttpClient injects the client used to
// post CIBA ping notifications. The notification service works on a shallow copy
// that never follows a redirect, so a 3xx answer fails the notification; the
// client itself is not modified and its transport is used as it is. Every
// notification ends after
// services_impl.BackchannelAuthenticationNotificationTimeout, or after the
// timeout of the client when that is shorter.
//
// With nil (the default) a client of wicket is used. While
// ClientRegistrationOutboundFilteringEnabled reports true it refuses non-public
// addresses and uses no proxy, so a notification to an internal address, or one
// that has to go through a proxy, fails; an injected client is not filtered,
// and restricting what it may reach is up to the host.
//
// A transport has to give up when the context of its request ends: one that
// does not keeps the goroutine of the notification for as long as it runs.
func (c *ServerConfig) SetBackchannelAuthenticationNotificationHttpClient(client *http.Client) {
	c.mustBeMutable("SetBackchannelAuthenticationNotificationHttpClient")
	c.backchannelAuthenticationNotificationHttpClient = client
}

// BackchannelAuthenticationNotificationHttpClient returns the host-provided
// client unchanged. Without one it returns a client that refuses non-public
// addresses while ClientRegistrationOutboundFilteringEnabled reports true, and
// nil otherwise; for nil the notification service uses its own default client.
func (c *ServerConfig) BackchannelAuthenticationNotificationHttpClient() *http.Client {
	if c == nil {
		return nil
	}
	if c.backchannelAuthenticationNotificationHttpClient != nil || !c.ClientRegistrationOutboundFilteringEnabled() {
		return c.backchannelAuthenticationNotificationHttpClient
	}
	return &http.Client{
		Timeout:   services_impl.BackchannelAuthenticationNotificationTimeout,
		Transport: guardedOutboundTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *ServerConfig) SetExternalFailurePath(path string) {
	c.mustBeMutable("SetExternalFailurePath")
	c.externalFailurePath = path
}

func (c *ServerConfig) ExternalFailurePath() string {
	if c == nil {
		return ""
	}
	return c.externalFailurePath
}

// SetExternalLoginSeeOtherRedirects makes the auth package's external login
// browser redirects (successful callback, access_denied, middleware failure,
// and the default challenge redirect) use 303 See Other instead of 302 Found.
// It feeds auth.Options.UseSeeOtherRedirects and is independent of
// WicketOptions.UseSeeOtherRedirects.
func (c *ServerConfig) SetExternalLoginSeeOtherRedirects(enabled bool) {
	c.mustBeMutable("SetExternalLoginSeeOtherRedirects")
	c.externalLoginSeeOtherRedirects = enabled
}

// ExternalLoginSeeOtherRedirects reports whether the external login 303 switch is on; false on a nil config.
func (c *ServerConfig) ExternalLoginSeeOtherRedirects() bool {
	if c == nil {
		return false
	}
	return c.externalLoginSeeOtherRedirects
}
