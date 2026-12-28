// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/accessor"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/responses"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// newServerConfigLogger returns the core logger. Its handler resolves
// config.Logger() on every Enabled/Handle call, so a SetLogger made after
// NewRoot() still takes effect; fallback is used while no logger is set.
func newServerConfigLogger(config *ServerConfig, fallback *slog.Logger) *slog.Logger {
	if config == nil {
		return fallback
	}
	fallbackHandler := slog.DiscardHandler
	if fallback != nil {
		fallbackHandler = fallback.Handler()
	}
	return slog.New(&serverConfigHandler{config: config, fallback: fallbackHandler, cache: new(atomic.Pointer[resolvedHandler])})
}

// serverConfigHandler delegates to the handler of the logger currently set on
// config, replaying WithAttrs/WithGroup operations in call order.
type serverConfigHandler struct {
	config   *ServerConfig
	fallback slog.Handler
	ops      []func(slog.Handler) slog.Handler
	// cache memoizes the derived handler for the last resolved base logger so
	// ops are not reapplied on every record. It is per handler (not shared
	// with derived handlers, whose ops differ).
	cache *atomic.Pointer[resolvedHandler]
}

type resolvedHandler struct {
	base    *slog.Logger
	handler slog.Handler
}

func (h *serverConfigHandler) target() slog.Handler {
	base := h.config.Logger()
	if cached := h.cache.Load(); cached != nil && cached.base == base {
		return cached.handler
	}
	handler := h.fallback
	if base != nil {
		// A host that sets the core logger (or a logger derived from it) back
		// onto the same config would otherwise recurse forever.
		if self, ok := base.Handler().(*serverConfigHandler); !ok || self.config != h.config {
			handler = base.Handler()
		}
	}
	for _, op := range h.ops {
		handler = op(handler)
	}
	h.cache.Store(&resolvedHandler{base: base, handler: handler})
	return handler
}

func (h *serverConfigHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.target().Enabled(ctx, level)
}

func (h *serverConfigHandler) Handle(ctx context.Context, record slog.Record) error {
	return h.target().Handle(ctx, record)
}

func (h *serverConfigHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	attrs = append([]slog.Attr(nil), attrs...)
	return h.with(func(handler slog.Handler) slog.Handler { return handler.WithAttrs(attrs) })
}

func (h *serverConfigHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return h.with(func(handler slog.Handler) slog.Handler { return handler.WithGroup(name) })
}

func (h *serverConfigHandler) with(op func(slog.Handler) slog.Handler) slog.Handler {
	ops := make([]func(slog.Handler) slog.Handler, len(h.ops), len(h.ops)+1)
	copy(ops, h.ops)
	return &serverConfigHandler{
		config:   h.config,
		fallback: h.fallback,
		ops:      append(ops, op),
		cache:    new(atomic.Pointer[resolvedHandler]),
	}
}

func newEndpoint(name string, path string, handler func(godi.Provider) (hosting.EndpointHandler, error)) *hosting.Endpoint {
	// Route paths are declared without a leading slash, while incoming request
	// paths always carry one; normalize here so the endpoint router can match the
	// registered path against the request path.
	return &hosting.Endpoint{Name: name, Path: utils.EnsureLeadingSlash(path), Handler: handler}
}

func endpointHandler[T hosting.EndpointHandler](p godi.Provider) (hosting.EndpointHandler, error) {
	return godi.GetRequired[T](p), nil
}

func requestFromProvider(p godi.Provider) *http.Request {
	if contextAccessor, ok := godi.Get[accessor.HttpContextAccessor](p); ok {
		return contextAccessor.Request()
	}
	return nil
}

func responseFromProvider(p godi.Provider) http.ResponseWriter {
	if contextAccessor, ok := godi.Get[accessor.HttpContextAccessor](p); ok {
		if responseAccessor, ok := contextAccessor.(accessor.HttpResponseWriterAccessor); ok {
			return responseAccessor.ResponseWriter()
		}
	}
	return nil
}

func newAuthorizeHandlerFromProvider(p godi.Provider) *handlers.AuthorizeHandler {
	handler := handlers.NewAuthorizeHandlerWithOptions(
		godi.GetRequired[validators.AuthorizeRequestValidator](p),
		godi.GetRequired[responses.AuthorizeInteractionResponseGenerator](p),
		godi.GetRequired[responses.AuthorizeResponseGenerator](p),
		godi.GetRequired[services.UserSession](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.PushedAuthorizationRequestsEnabled() {
		handler.SetPushedAuthorizationConsumer(pushedAuthorizationFromProvider(p))
	}
	return handler
}

func newAuthorizeCallbackHandlerFromProvider(p godi.Provider) *handlers.AuthorizeCallbackHandler {
	parameters, _ := godi.Get[storage.AuthorizationParametersMessageStore](p)
	handler := handlers.NewAuthorizeCallbackHandlerWithOptions(
		godi.GetRequired[validators.AuthorizeRequestValidator](p),
		godi.GetRequired[responses.AuthorizeInteractionResponseGenerator](p),
		godi.GetRequired[responses.AuthorizeResponseGenerator](p),
		godi.GetRequired[services.UserSession](p),
		godi.GetRequired[storage.ConsentMessageStore](p),
		parameters,
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	handler.SetClock(godi.GetRequired[services.SystemClock](p))
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.PushedAuthorizationRequestsEnabled() {
		handler.SetPushedAuthorizationConsumer(pushedAuthorizationFromProvider(p))
	}
	return handler
}

func newTokenHandlerFromProvider(p godi.Provider) *handlers.TokenHandler {
	handler := handlers.NewTokenHandlerWithOptions(
		withClientCredentialsAuthentication(p, withCertificateBoundAccessTokens(p, clientAuthenticatorFromProvider(p))),
		unavailableTokenRequestValidator{godi.GetRequired[validators.TokenRequestValidator](p)},
		godi.GetRequired[responses.TokenResponseGenerator](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	acceptDPoPProofs(p, handler)
	return handler
}

// dpopProofAcceptor is an endpoint that accepts DPoP proofs: the token
// endpoint, the pushed authorization request endpoint and the userinfo
// endpoint. All of them issue and check server nonces on the same surface.
type dpopProofAcceptor interface {
	SetDPoP(verifier *dpop.Verifier, registry replay.Registry, options dpop.Options, clock services.SystemClock)
	SetDPoPNonces(sealer *dpop.NonceSealer)
	SetDPoPExternalBaseUrl(base string)
}

// acceptDPoPProofs makes handler accept DPoP proofs while DPoP is enabled.
// The replay registry is resolved only while DPoP is enabled, the nonce key
// seam only while nonces are required as well; a nonce key seam that
// cannot be used fails every nonce, so the requests are answered with a
// server error.
func acceptDPoPProofs(p godi.Provider, handler dpopProofAcceptor) {
	cfg, ok := godi.Get[*ServerConfig](p)
	if !ok || !cfg.DPoPEnabled() {
		return
	}
	options := cfg.DPoPOptions()
	handler.SetDPoP(
		dpop.NewVerifier(options),
		godi.GetRequired[replay.Registry](p),
		options,
		godi.GetRequired[services.SystemClock](p),
	)
	if base := cfg.DPoPExternalBaseUrl(); base != "" {
		handler.SetDPoPExternalBaseUrl(base)
	}
	if options.RequireNonce {
		keys, err := cfg.dpopNonceKeysForFeature()
		if err != nil {
			if logger, ok := godi.Get[*slog.Logger](p); ok && logger != nil {
				logger.Error("DPoP server nonces are required but cannot be served", slog.String("error", err.Error()))
			}
			keys = failingNonceKeys{err: err}
		}
		handler.SetDPoPNonces(dpop.NewNonceSealer(keys, options))
	}
}

func newDiscoveryHandlerFromProvider(p godi.Provider) *handlers.DiscoveryHandler {
	endpoints := godi.GetServices[*hosting.Endpoint](p)
	endpointPaths := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		endpointPaths = append(endpointPaths, endpoint.Path)
	}
	logger := godi.GetRequired[*slog.Logger](p)
	if cfg, ok := godi.Get[*ServerConfig](p); ok {
		logger = cfg.discoveryWarnings.once(logger)
	}
	handler := handlers.NewDiscoveryHandler(
		discoveryGeneratorWithLogger(p, logger),
		godi.GetRequired[services.ServerUrls](p),
		godi.GetRequired[services.IssuerNameService](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		endpointPaths,
		godi.GetRequired[services.BackchannelLogoutService](p),
		godi.GetRequired[validators.SecretsListParser](p),
		logger,
	)
	if algorithms, ok := clientAssertionSigningAlgorithms(p); ok {
		handler.SetClientAssertionSigningAlgorithms(algorithms)
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.ClientCertificateAuthenticationEnabled() {
		handler.ServeClientCertificateAuthentication()
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.AsymmetricRequestObjectsRequired() {
		handler.ServeAsymmetricRequestObjectsOnly()
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.PushedAuthorizationRequestsEnabled() {
		handler.ServePushedAuthorization(cfg.PushedAuthorizationRequestsOptions().RequireForAllClients)
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.ClientRegistrationEnabled() {
		handler.ServeClientRegistration()
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.DPoPEnabled() {
		handler.ServeDPoP(cfg.DPoPOptions().SigningAlgorithms)
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.AccountCreationUrl() != "" {
		handler.ServeAccountCreation()
	}
	if cfg, ok := godi.Get[*ServerConfig](p); ok && cfg.HighSecurityProfileEnabled() {
		handler.ServeHighSecurityProfile()
	}
	handler.ServeSignedIntrospection(godi.GetRequired[services.KeyMaterialService](p))
	return handler
}

// discoveryGeneratorWithLogger returns the generator of p, built again with
// logger if it is the one of this module. Another generator is left as it is.
func discoveryGeneratorWithLogger(p godi.Provider, logger *slog.Logger) responses.DiscoveryResponseGenerator {
	generator := godi.GetRequired[responses.DiscoveryResponseGenerator](p)
	if _, ok := generator.(*responses_impl.DiscoveryResponseGenerator); !ok {
		return generator
	}
	return responses_impl.NewDiscoveryResponseGenerator(
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*validators_impl.ExtensionGrantValidator](p),
		godi.GetRequired[services.KeyMaterialService](p),
		godi.GetRequired[validators.ResourceOwnerPasswordValidator](p),
		godi.GetRequired[storage.ResourceStore](p),
		godi.GetRequired[validators.SecretsListParser](p),
		logger,
	)
}

func newDiscoveryKeyHandlerFromProvider(p godi.Provider) *handlers.DiscoveryKeyHandler {
	return handlers.NewDiscoveryKeyHandler(
		godi.GetRequired[responses.DiscoveryResponseGenerator](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
}

func newCheckSessionHandlerFromProvider(p godi.Provider) *handlers.CheckSessionHandler {
	return handlers.NewCheckSessionHandler(
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
}

func newBackchannelAuthenticationHandlerFromProvider(p godi.Provider) *handlers.BackchannelAuthenticationHandler {
	return handlers.NewBackchannelAuthenticationHandlerWithOptions(
		clientAuthenticatorFromProvider(p),
		withBackchannelAuthenticationRequestObjects(p, godi.GetRequired[validators.BackchannelAuthenticationRequestValidator](p)),
		godi.GetRequired[*config_options.WicketOptions](p),
	)
}

func newIntrospectionHandlerFromProvider(p godi.Provider) *handlers.IntrospectionHandler {
	handler := handlers.NewIntrospectionHandlerWithOptions(
		apiAuthenticatorFromProvider(p),
		godi.GetRequired[validators.IntrospectionRequestValidator](p),
		godi.GetRequired[responses.IntrospectionResponseGenerator](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	handler.ServeSignedResponses(
		godi.GetRequired[services.KeyMaterialService](p),
		godi.GetRequired[services.IssuerNameService](p),
		godi.GetRequired[services.SystemClock](p),
	)
	handler.SetAudienceResourceStore(godi.GetRequired[storage.ResourceStore](p))
	return handler
}

func newTokenRevocationHandlerFromProvider(p godi.Provider) *handlers.TokenRevocationHandler {
	return handlers.NewTokenRevocationHandler(
		clientAuthenticatorFromProvider(p),
		godi.GetRequired[validators.TokenRevocationRequestValidator](p),
		godi.GetRequired[responses.TokenRevocationResponseGenerator](p),
		godi.GetRequired[storage.RefreshTokenStore](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
}

func newDeviceAuthorizationHandlerFromProvider(p godi.Provider) *handlers.DeviceAuthorizationHandler {
	return handlers.NewDeviceAuthorizationHandler(
		clientAuthenticatorFromProvider(p),
		godi.GetRequired[validators.DeviceAuthorizationRequestValidator](p),
		godi.GetRequired[responses.DeviceAuthorizationResponseGenerator](p),
		godi.GetRequired[services.ServerUrls](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
}

func newUserInfoHandlerFromProvider(p godi.Provider) *handlers.UserInfoHandler {
	handler := handlers.NewUserInfoHandler(
		godi.GetRequired[*validators_impl.BearerTokenUsageValidator](p),
		godi.GetRequired[validators.UserInfoRequestValidator](p),
		godi.GetRequired[responses.UserInfoResponseGenerator](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	// A token bound to a client certificate is checked whether or not the
	// feature is enabled, so the handler always reads certificates from the
	// same source as the token endpoint.
	if cfg, ok := godi.Get[*ServerConfig](p); ok {
		handler.SetClientCertificateSource(cfg.ClientCertificateSource())
	}
	acceptDPoPProofs(p, handler)
	return handler
}

func newEndSessionHandlerFromProvider(p godi.Provider) *handlers.EndSessionHandler {
	return handlers.NewEndSessionHandler(
		godi.GetRequired[validators.EndSessionRequestValidator](p),
		godi.GetRequired[services.UserSession](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
}

// newEndSessionCallbackHandlerFromProvider builds the end-session callback
// handler. The revocation of online refresh tokens at logout is read here,
// per resolution, because the host declares it after the container is built;
// the stores are resolved only when it is in effect.
func newEndSessionCallbackHandlerFromProvider(p godi.Provider) *handlers.EndSessionCallbackHandler {
	handler := handlers.NewEndSessionCallbackHandler(
		godi.GetRequired[validators.EndSessionRequestValidator](p),
		godi.GetRequired[services.BackchannelLogoutService](p),
		godi.GetRequired[storage.MessageStore[models_contexts.LogoutNotificationContext]](p),
		godi.GetRequired[services.SystemClock](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		godi.GetRequired[*slog.Logger](p),
	)
	if godi.GetRequired[*ServerConfig](p).RevokeOnlineRefreshTokensOnLogout() {
		handler.SetOnlineRefreshTokenRevoker(services_impl.NewLogoutRefreshTokenRevoker(
			godi.GetRequired[storage.RefreshTokenStore](p),
			godi.GetRequired[sessionpkg.Store](p),
			godi.GetRequired[services.SystemClock](p),
			godi.GetRequired[*slog.Logger](p),
		))
	}
	return handler
}
