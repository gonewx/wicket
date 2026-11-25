// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package schemes

import (
	"log/slog"
	"net/http"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dynamicscheme"
)

// AuthSchemeProvider is a two-state authentication scheme provider. When the
// dynamic subsystem is disabled it is a pure pass-through to the inner static
// registry. When enabled it merges the static registry view with runtime
// providers resolved from the dynamic resolver, static entries taking precedence
// on a name conflict. Default-scheme selection always delegates to the static
// registry: choosing the default is a host configuration decision and is not
// influenced by runtime rows.
type AuthSchemeProvider struct {
	inner    auth.SchemeProvider
	resolver *dynamicscheme.Resolver
	logger   *slog.Logger
}

// NewAuthSchemeProvider builds the scheme provider over the inner static
// registry decorator, the dynamic resolver, and options. A nil inner decorator
// or a disabled resolver yields pure static pass-through.
func NewAuthSchemeProvider(
	inner *wicket.Decorator[auth.SchemeProvider],
	dynamicProviders *config_options.DynamicProviderOptions,
	resolver *dynamicscheme.Resolver,
	logger *slog.Logger,
) AuthSchemeProvider {
	provider := AuthSchemeProvider{resolver: resolver, logger: logger}
	if inner != nil {
		provider.inner = inner.Instance
	}
	return provider
}

// dynamicEnabled reports whether merged dynamic behavior is active.
func (p AuthSchemeProvider) dynamicEnabled() bool {
	return p.resolver != nil && p.resolver.Enabled()
}

func (p AuthSchemeProvider) GetAllSchemes() []*auth.Scheme {
	if p.inner == nil {
		return nil
	}
	static := p.inner.GetAllSchemes()
	if !p.dynamicEnabled() {
		return static
	}
	providers, err := p.resolver.All()
	if err != nil {
		p.logDynamicError("list dynamic schemes", err)
		return static
	}
	return mergeDynamic(static, nil, providers)
}

func (p AuthSchemeProvider) GetScheme(name string) *auth.Scheme {
	if p.inner == nil {
		return nil
	}
	if scheme := p.inner.GetScheme(name); scheme != nil {
		return scheme
	}
	if !p.dynamicEnabled() {
		return nil
	}
	provider, ok, err := p.resolver.Get(name)
	if err != nil {
		p.logDynamicError("resolve dynamic scheme", err)
		return nil
	}
	if !ok {
		return nil
	}
	return schemeFromProvider(provider)
}

func (p AuthSchemeProvider) GetDefaultAuthenticateScheme() *auth.Scheme {
	return p.innerDefault(auth.SchemeProvider.GetDefaultAuthenticateScheme)
}

// UnregisteredDefaultAuthenticateScheme returns the default authenticate scheme
// name the inner registry reports as unregistered, unless a dynamic provider
// carries that name. It is "" when the inner registry cannot report one, and
// when the dynamic lookup fails, since the name is then not known to be
// unregistered. The dynamic scheme still does not become the default.
func (p AuthSchemeProvider) UnregisteredDefaultAuthenticateScheme() string {
	reporter, ok := p.inner.(interface {
		UnregisteredDefaultAuthenticateScheme() string
	})
	if !ok {
		return ""
	}
	return p.notDynamic(reporter.UnregisteredDefaultAuthenticateScheme())
}

// UnregisteredDefaultChallengeScheme is the challenge counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p AuthSchemeProvider) UnregisteredDefaultChallengeScheme() string {
	return p.innerUnregistered(verbDefaultReporter.UnregisteredDefaultChallengeScheme)
}

// UnregisteredDefaultForbidScheme is the forbid counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p AuthSchemeProvider) UnregisteredDefaultForbidScheme() string {
	return p.innerUnregistered(verbDefaultReporter.UnregisteredDefaultForbidScheme)
}

// UnregisteredDefaultSignInScheme is the sign-in counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p AuthSchemeProvider) UnregisteredDefaultSignInScheme() string {
	return p.innerUnregistered(verbDefaultReporter.UnregisteredDefaultSignInScheme)
}

// UnregisteredDefaultSignOutScheme is the sign-out counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p AuthSchemeProvider) UnregisteredDefaultSignOutScheme() string {
	return p.innerUnregistered(verbDefaultReporter.UnregisteredDefaultSignOutScheme)
}

func (p AuthSchemeProvider) GetDefaultChallengeScheme() *auth.Scheme {
	return p.innerDefault(auth.SchemeProvider.GetDefaultChallengeScheme)
}

func (p AuthSchemeProvider) GetDefaultForbidScheme() *auth.Scheme {
	return p.innerDefault(auth.SchemeProvider.GetDefaultForbidScheme)
}

func (p AuthSchemeProvider) GetDefaultSignInScheme() *auth.Scheme {
	return p.innerDefault(auth.SchemeProvider.GetDefaultSignInScheme)
}

func (p AuthSchemeProvider) GetDefaultSignOutScheme() *auth.Scheme {
	return p.innerDefault(auth.SchemeProvider.GetDefaultSignOutScheme)
}

func (p AuthSchemeProvider) AddScheme(scheme *auth.Scheme) error {
	if p.inner == nil {
		return nil
	}
	return p.inner.AddScheme(scheme)
}

func (p AuthSchemeProvider) TryAddScheme(scheme *auth.Scheme) bool {
	return p.inner != nil && p.inner.TryAddScheme(scheme)
}

func (p AuthSchemeProvider) RemoveScheme(name string) bool {
	return p.inner != nil && p.inner.RemoveScheme(name)
}

func (p AuthSchemeProvider) GetRequestHandlerSchemes() ([]*auth.Scheme, error) {
	if p.inner == nil {
		return nil, nil
	}
	static, err := p.inner.GetRequestHandlerSchemes()
	if err != nil || !p.dynamicEnabled() {
		return static, err
	}
	providers, resolveErr := p.resolver.All()
	if resolveErr != nil {
		p.logDynamicError("list dynamic request handler schemes", resolveErr)
		return static, nil
	}
	// Dedupe against every static scheme, not just the static handlers: a
	// dynamic provider sharing a name with a static non-handler scheme resolves
	// to the static entry through GetScheme, so it must not enter the handler
	// list where the authentication middleware would dispatch by that name.
	return mergeDynamic(static, p.inner.GetAllSchemes(), providers), nil
}

// innerDefault delegates a default-scheme lookup to the static registry.
func (p AuthSchemeProvider) innerDefault(pick func(auth.SchemeProvider) *auth.Scheme) *auth.Scheme {
	if p.inner == nil {
		return nil
	}
	return pick(p.inner)
}

// verbDefaultReporter is the optional inner registry contract behind the
// challenge, forbid, sign-in and sign-out unregistered default names.
type verbDefaultReporter interface {
	UnregisteredDefaultChallengeScheme() string
	UnregisteredDefaultForbidScheme() string
	UnregisteredDefaultSignInScheme() string
	UnregisteredDefaultSignOutScheme() string
}

// innerUnregistered returns the unregistered default name the inner registry
// reports, filtered by notDynamic; "" when the inner registry cannot report one.
func (p AuthSchemeProvider) innerUnregistered(pick func(verbDefaultReporter) string) string {
	reporter, ok := p.inner.(verbDefaultReporter)
	if !ok {
		return ""
	}
	return p.notDynamic(pick(reporter))
}

// notDynamic returns name unless a dynamic provider carries it or the dynamic
// lookup fails. It uses resolver.Get because GetScheme hides resolver errors.
func (p AuthSchemeProvider) notDynamic(name string) string {
	if name == "" || !p.dynamicEnabled() {
		return name
	}
	if _, found, err := p.resolver.Get(name); err != nil || found {
		return ""
	}
	return name
}

// logDynamicError records a resolver failure; the provider degrades to the
// static view because SchemeProvider methods have no error return and consumers
// must not fail on a dynamic-store hiccup.
func (p AuthSchemeProvider) logDynamicError(action string, err error) {
	if p.logger != nil {
		p.logger.Warn("dynamic scheme resolution degraded to static view",
			slog.String("action", action),
			slog.Any("error", err),
		)
	}
}

// mergeDynamic folds dynamic providers into the static scheme view. Static
// entries are kept verbatim and in order (including any nil entry) and win on a
// name conflict; dynamic providers follow in resolver order. reserved lists
// further static schemes that are not part of the result but whose names still
// shadow a dynamic provider (nil entries skipped), so a view that is a subset
// of the static registry dedupes the same way GetScheme resolves names. Only a
// nil provider is guarded here, skipped silently by the same rule
// buildSnapshot applies to nil, as defence in depth should the resolver ever
// hand a nil through. GetAllSchemes and GetRequestHandlerSchemes share this
// helper so both views stay symmetric.
func mergeDynamic(static, reserved []*auth.Scheme, providers []*dynamicscheme.Provider) []*auth.Scheme {
	seen := make(map[string]struct{}, len(static)+len(reserved))
	for _, scheme := range reserved {
		if scheme != nil {
			seen[scheme.Name] = struct{}{}
		}
	}
	merged := make([]*auth.Scheme, 0, len(static)+len(providers))
	for _, scheme := range static {
		if scheme != nil {
			seen[scheme.Name] = struct{}{}
		}
		merged = append(merged, scheme)
	}
	for _, provider := range providers {
		if provider == nil {
			continue
		}
		if _, ok := seen[provider.Scheme]; ok {
			continue
		}
		merged = append(merged, schemeFromProvider(provider))
	}
	return merged
}

// schemeFromProvider adapts a dynamic provider record to an authentication
// scheme: the provider scheme becomes the scheme name and the protocol becomes
// the handler type. Dynamic providers exist to activate remote callbacks, so
// their schemes carry the request-handling capability.
func schemeFromProvider(provider *dynamicscheme.Provider) *auth.Scheme {
	scheme := auth.NewScheme(provider.Scheme, provider.Protocol)
	scheme.HandlesRequests = true
	return scheme
}

// UseSchemeAuthMiddleware returns request middleware for the dynamic scheme
// subsystem. When the subsystem is disabled it is a no-op; when enabled it is a
// pass-through. Callback dispatch for every request-handler scheme — static and
// dynamic alike — is performed in a single place by the authentication
// middleware, which drives the merged scheme view (GetRequestHandlerSchemes
// already folds dynamic providers into the static registry). This middleware
// stays as the dynamic subsystem's activation seam so the two never dispatch the
// same callback twice. The options argument selects the branch.
func UseSchemeAuthMiddleware(logger *slog.Logger, dynamicProviders *config_options.DynamicProviderOptions) func(http.Handler) http.Handler {
	enabled := dynamicProviders != nil && dynamicProviders.Enabled
	if !enabled {
		return func(next http.Handler) http.Handler {
			return next
		}
	}
	if logger != nil {
		logger.Debug("dynamic scheme authentication middleware active")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
		})
	}
}
