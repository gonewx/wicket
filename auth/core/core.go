// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/internal/loginhandlers"
	"github.com/gonewx/wicket/utils"
)

// SchemeProvider is registered as a singleton shared across requests, and the
// registration surface is public, so registry reads and writes synchronize on
// a lock even though assembly-time registration is single-threaded today.
type SchemeProvider struct {
	mu      sync.RWMutex
	schemes []*auth.Scheme
	options *auth.Options
}

func NewSchemeProvider(options *auth.Options) *SchemeProvider {
	if options == nil {
		options = auth.NewOptions()
	}
	return &SchemeProvider{options: options}
}

func (p *SchemeProvider) GetAllSchemes() []*auth.Scheme {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]*auth.Scheme(nil), p.schemes...)
}

func (p *SchemeProvider) GetScheme(name string) *auth.Scheme {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.findScheme(name)
}

// findScheme scans the registry without locking; callers hold p.mu.
func (p *SchemeProvider) findScheme(name string) *auth.Scheme {
	for _, scheme := range p.schemes {
		if scheme.Name == name {
			return scheme
		}
	}
	return nil
}

// Default-scheme resolution comes strictly from configuration, never from an
// implicitly-chosen registered scheme. Each category consults its own configured
// default and falls back through a chain that ends at the overall DefaultScheme.
// Sign-out falls back to the sign-in default; forbid falls back to the challenge
// default. Fallback does not check whether the resolved scheme declares the
// matching handler capability.

func (p *SchemeProvider) GetDefaultAuthenticateScheme() *auth.Scheme {
	return p.schemeByName(p.defaultAuthenticateName())
}

// UnregisteredDefaultAuthenticateScheme returns the configured default
// authenticate scheme name when no scheme is registered under it, and "" when
// the name resolves or no default is configured.
func (p *SchemeProvider) UnregisteredDefaultAuthenticateScheme() string {
	return p.unregisteredName(p.defaultAuthenticateName())
}

func (p *SchemeProvider) GetDefaultChallengeScheme() *auth.Scheme {
	return p.schemeByName(p.defaultChallengeName())
}

func (p *SchemeProvider) GetDefaultForbidScheme() *auth.Scheme {
	return p.schemeByName(p.defaultForbidName())
}

func (p *SchemeProvider) GetDefaultSignInScheme() *auth.Scheme {
	return p.schemeByName(p.defaultSignInName())
}

func (p *SchemeProvider) GetDefaultSignOutScheme() *auth.Scheme {
	return p.schemeByName(p.defaultSignOutName())
}

// UnregisteredDefaultChallengeScheme is the challenge counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p *SchemeProvider) UnregisteredDefaultChallengeScheme() string {
	return p.unregisteredName(p.defaultChallengeName())
}

// UnregisteredDefaultForbidScheme is the forbid counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p *SchemeProvider) UnregisteredDefaultForbidScheme() string {
	return p.unregisteredName(p.defaultForbidName())
}

// UnregisteredDefaultSignInScheme is the sign-in counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p *SchemeProvider) UnregisteredDefaultSignInScheme() string {
	return p.unregisteredName(p.defaultSignInName())
}

// UnregisteredDefaultSignOutScheme is the sign-out counterpart of
// UnregisteredDefaultAuthenticateScheme.
func (p *SchemeProvider) UnregisteredDefaultSignOutScheme() string {
	return p.unregisteredName(p.defaultSignOutName())
}

func (p *SchemeProvider) defaultAuthenticateName() string {
	return firstNonEmpty(p.options.DefaultAuthenticateScheme, p.options.DefaultScheme)
}

func (p *SchemeProvider) defaultChallengeName() string {
	return firstNonEmpty(p.options.DefaultChallengeScheme, p.options.DefaultScheme)
}

func (p *SchemeProvider) defaultSignInName() string {
	return firstNonEmpty(p.options.DefaultSignInScheme, p.options.DefaultScheme)
}

func (p *SchemeProvider) defaultForbidName() string {
	return firstNonEmpty(p.options.DefaultForbidScheme, p.defaultChallengeName())
}

func (p *SchemeProvider) defaultSignOutName() string {
	return firstNonEmpty(p.options.DefaultSignOutScheme, p.defaultSignInName())
}

// unregisteredName returns name when no scheme is registered under it, and ""
// otherwise.
func (p *SchemeProvider) unregisteredName(name string) string {
	if p.schemeByName(name) != nil {
		return ""
	}
	return name
}

// schemeByName resolves a configured default name to a registered scheme; an
// empty name (no default configured) yields no scheme.
func (p *SchemeProvider) schemeByName(name string) *auth.Scheme {
	if name == "" {
		return nil
	}
	return p.GetScheme(name)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (p *SchemeProvider) AddScheme(scheme *auth.Scheme) error {
	if scheme == nil {
		return fmt.Errorf("auth scheme is nil")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.findScheme(scheme.Name) != nil {
		return fmt.Errorf("auth scheme %q already exists", scheme.Name)
	}
	p.schemes = append(p.schemes, scheme)
	return nil
}

func (p *SchemeProvider) TryAddScheme(scheme *auth.Scheme) bool {
	if scheme == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.findScheme(scheme.Name) != nil {
		return false
	}
	p.schemes = append(p.schemes, scheme)
	return true
}

// RemoveScheme drops the named scheme and reports whether it was present. A
// removed name is released for re-registration.
func (p *SchemeProvider) RemoveScheme(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, scheme := range p.schemes {
		if scheme.Name == name {
			p.schemes = append(p.schemes[:i], p.schemes[i+1:]...)
			return true
		}
	}
	return false
}

// GetRequestHandlerSchemes lists the registered schemes marked as request
// handlers. The capability travels on the scheme record because handlers are
// resolved per request and the registry is the only static knowledge source.
func (p *SchemeProvider) GetRequestHandlerSchemes() ([]*auth.Scheme, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var schemes []*auth.Scheme
	for _, scheme := range p.schemes {
		if scheme.HandlesRequests {
			schemes = append(schemes, scheme)
		}
	}
	return schemes, nil
}

// HandlerProvider is request-scoped. It keeps one handler for each scheme. The
// mutex guards the cache only: a handler serves one goroutine at a time, and so
// does the request scope it is resolved from, which refuses concurrent use.
type HandlerProvider struct {
	schemes  auth.SchemeProvider
	provider godi.Provider
	mu       sync.Mutex
	handlers map[string]activeHandler
}

// activeHandler is a handler with what it was initialized with.
type activeHandler struct {
	auth.Handler
	scheme   *auth.Scheme
	request  *http.Request
	response http.ResponseWriter
	// failed is set when the last Initialize returned an error.
	failed bool
}

func NewHandlerProvider(schemes auth.SchemeProvider, provider godi.Provider) *HandlerProvider {
	return &HandlerProvider{schemes: schemes, provider: provider, handlers: map[string]activeHandler{}}
}

// ErrHandlerNotRegistered reports that a registered scheme has no handler: no
// keyed auth.Handler in the request scope, and no external login added under
// its name. It is a constant wiring error. Errors returned by
// HandlerProvider.GetHandler for that case wrap it, so callers can match it
// with errors.Is.
var ErrHandlerNotRegistered = errors.New("no authentication handler registered")

// GetHandler resolves the handler for a scheme name through the request scope,
// keyed by the scheme name, or else makes the one of the external login added
// under that name. It initializes the handler and reuses it for the remainder
// of the request. An unregistered scheme yields no handler and no error; a
// registered scheme with no resolvable handler yields an error naming it that
// wraps ErrHandlerNotRegistered. A failing Initialize is returned as is and
// does not match ErrHandlerNotRegistered.
//
// When a later call brings another response writer, such as one that a
// middleware put around the first, the handler is initialized again with it. It
// keeps the request of the first call and the result of an authentication.
// Without a writer it keeps the writer of the last call that had one.
func (p *HandlerProvider) GetHandler(request *http.Request, response http.ResponseWriter, schemeName string) (auth.Handler, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cached, ok := p.handlers[schemeName]
	if ok && !cached.failed && (response == nil || sameWriter(cached.response, response)) {
		return cached.Handler, nil
	}
	if ok {
		if response == nil {
			response = cached.response
		}
		err := cached.Initialize(cached.request, response, cached.scheme)
		cached.response, cached.failed = response, err != nil
		p.handlers[schemeName] = cached
		if err != nil {
			return nil, err
		}
		return cached.Handler, nil
	}
	scheme := p.schemes.GetScheme(schemeName)
	if scheme == nil {
		return nil, nil
	}
	handler, ok := p.newHandler(schemeName)
	if !ok || handler == nil {
		return nil, fmt.Errorf("%w for scheme %q", ErrHandlerNotRegistered, schemeName)
	}
	if err := handler.Initialize(request, response, scheme); err != nil {
		return nil, err
	}
	p.handlers[schemeName] = activeHandler{Handler: handler, scheme: scheme, request: request, response: response}
	return handler, nil
}

// sameWriter reports whether a and b are one writer. Writers that cannot be
// compared count as different.
func sameWriter(a, b http.ResponseWriter) bool {
	return reflect.TypeOf(a) == reflect.TypeOf(b) && reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() && a == b
}

// newHandler makes the handler registered under the scheme name, or the one of
// the external login of that name when there is none.
func (p *HandlerProvider) newHandler(schemeName string) (auth.Handler, bool) {
	if handler, ok := godi.GetKeyed[auth.Handler](p.provider, schemeName); ok {
		return handler, true
	}
	source, ok := godi.Get[loginhandlers.LoginHandlerSource](p.provider)
	if !ok {
		return nil, false
	}
	handler := source.NewHandler(p.provider, schemeName)
	return handler, handler != nil
}

type NoopClaimsTransformation struct{}

func NewNoopClaimsTransformation() *NoopClaimsTransformation {
	return &NoopClaimsTransformation{}
}

func (NoopClaimsTransformation) Transform(principal *claims.ClaimsPrincipal) (*claims.ClaimsPrincipal, error) {
	return principal, nil
}

type Service struct {
	schemes  auth.SchemeProvider
	handlers auth.HandlerProvider
}

func NewService(schemes auth.SchemeProvider, handlers auth.HandlerProvider) *Service {
	return &Service{schemes: schemes, handlers: handlers}
}

func (s *Service) Authenticate(r *http.Request, w http.ResponseWriter, scheme string) (*auth.Result, error) {
	if scheme == "" {
		if def := s.schemes.GetDefaultAuthenticateScheme(); def != nil {
			scheme = def.Name
		}
	}
	handler, err := s.handlers.GetHandler(r, w, scheme)
	if err != nil || handler == nil {
		return auth.NoResult(), err
	}
	return handler.Authenticate()
}

func (s *Service) Challenge(r *http.Request, w http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if scheme == "" {
		if def := s.schemes.GetDefaultChallengeScheme(); def != nil {
			scheme = def.Name
		} else if reporter, ok := s.schemes.(unregisteredVerbDefaultReporter); ok {
			if name := reporter.UnregisteredDefaultChallengeScheme(); name != "" {
				return unregisteredDefaultError("challenge", name)
			}
		}
	}
	handler, err := s.handlers.GetHandler(r, w, scheme)
	if err != nil || handler == nil {
		return err
	}
	return handler.Challenge(properties)
}

func (s *Service) Forbid(r *http.Request, w http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if scheme == "" {
		if def := s.schemes.GetDefaultForbidScheme(); def != nil {
			scheme = def.Name
		} else if reporter, ok := s.schemes.(unregisteredVerbDefaultReporter); ok {
			if name := reporter.UnregisteredDefaultForbidScheme(); name != "" {
				return unregisteredDefaultError("forbid", name)
			}
		}
	}
	handler, err := s.handlers.GetHandler(r, w, scheme)
	if err != nil || handler == nil {
		return err
	}
	return handler.Forbid(properties)
}

func (s *Service) SignIn(r *http.Request, w http.ResponseWriter, scheme string, principal *claims.ClaimsPrincipal, properties *auth.Properties) error {
	if scheme == "" {
		if def := s.schemes.GetDefaultSignInScheme(); def != nil {
			scheme = def.Name
		} else if reporter, ok := s.schemes.(unregisteredVerbDefaultReporter); ok {
			if name := reporter.UnregisteredDefaultSignInScheme(); name != "" {
				return unregisteredDefaultError("sign-in", name)
			}
		}
	}
	handler, err := s.handlers.GetHandler(r, w, scheme)
	if err != nil || handler == nil {
		return err
	}
	if signIn, ok := handler.(auth.SignInHandler); ok {
		return signIn.SignIn(principal, properties)
	}
	return fmt.Errorf("sign-in is unsupported")
}

func (s *Service) SignOut(r *http.Request, w http.ResponseWriter, scheme string, properties *auth.Properties) error {
	if scheme == "" {
		if def := s.schemes.GetDefaultSignOutScheme(); def != nil {
			scheme = def.Name
		} else if reporter, ok := s.schemes.(unregisteredVerbDefaultReporter); ok {
			if name := reporter.UnregisteredDefaultSignOutScheme(); name != "" {
				return unregisteredDefaultError("sign-out", name)
			}
		}
	}
	handler, err := s.handlers.GetHandler(r, w, scheme)
	if err != nil || handler == nil {
		return err
	}
	if signOut, ok := handler.(auth.SignOutHandler); ok {
		return signOut.SignOut(properties)
	}
	return fmt.Errorf("sign-out is unsupported")
}

type resultContextKey struct{}

// ContextWithResult returns a context carrying the authentication result for
// downstream consumers.
func ContextWithResult(ctx context.Context, result *auth.Result) context.Context {
	return context.WithValue(ctx, resultContextKey{}, result)
}

// ResultFromContext returns the authentication result placed on the context by
// the middleware, or nil when the request is anonymous.
func ResultFromContext(ctx context.Context) *auth.Result {
	if result, ok := ctx.Value(resultContextKey{}).(*auth.Result); ok {
		return result
	}
	return nil
}

// unregisteredDefaultReporter is optionally implemented by an
// auth.SchemeProvider so Middleware can tell a default authenticate scheme that
// is configured but not registered from one that is not configured.
type unregisteredDefaultReporter interface {
	// UnregisteredDefaultAuthenticateScheme returns the configured default
	// authenticate scheme name only when it is known not to be registered, and
	// "" otherwise.
	UnregisteredDefaultAuthenticateScheme() string
}

// unregisteredVerbDefaultReporter is optionally implemented by an
// auth.SchemeProvider so Service can tell a default scheme that is configured
// but not registered from one that is not configured. It is separate from
// unregisteredDefaultReporter so a provider implementing only that one keeps
// the Middleware warning. Each method returns the configured default name only
// when it is known not to be registered, and "" otherwise.
type unregisteredVerbDefaultReporter interface {
	UnregisteredDefaultChallengeScheme() string
	UnregisteredDefaultForbidScheme() string
	UnregisteredDefaultSignInScheme() string
	UnregisteredDefaultSignOutScheme() string
}

// unregisteredDefaultError reports that the default scheme of an operation is
// configured under a name that is not registered.
func unregisteredDefaultError(operation, name string) error {
	return fmt.Errorf("The configured default %s scheme %q is not registered. %w", operation, name, wicket.InvalidOperationException)
}

// Middleware drives the authentication passes for each request. failurePath
// selects the external login failure response: when non-empty, a failed
// request-handler leg redirects there with a neutral error query parameter;
// when empty, it terminates the request with a 500 so the failure surfaces
// rather than falling through to a bare 404.
func Middleware(provider auth.SchemeProvider, logger *slog.Logger, failurePath string) func(http.Handler) http.Handler {
	// Wiring diagnostics are deduplicated per middleware instance, each cause
	// tracked on its own. In the default authenticate pass, a missing scope, a
	// missing HandlerProvider, and a default scheme registered with no keyed
	// handler (ErrHandlerNotRegistered) each warn once per scheme, and a
	// configured default scheme name that is not registered warns once (after
	// that the provider is no longer queried for it). In the
	// request-handler dispatch, a missing scope and a missing HandlerProvider
	// warn once each, a handler missing the auth.RequestHandler contract once
	// per scheme, and a registered scheme with no keyed handler
	// (ErrHandlerNotRegistered) once per scheme. The default pass and the
	// dispatch track their causes separately, so neither suppresses the
	// other's warning. They are constant wiring errors, so warning on every
	// request would only flood the log. Other resolution failures, such as a
	// failing Initialize, may depend on the request and still warn on every
	// request.
	var missingScopeOnce, missingHandlersOnce sync.Once
	var defaultUnregisteredWarned atomic.Bool
	var defaultMissingScopeWarned sync.Map    // scheme name -> struct{}
	var defaultMissingHandlersWarned sync.Map // scheme name -> struct{}
	var defaultNotRegisteredWarned sync.Map   // scheme name -> struct{}
	var contractWarned sync.Map               // scheme name -> struct{}
	var notRegisteredWarned sync.Map          // scheme name -> struct{}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if scheme := provider.GetDefaultAuthenticateScheme(); scheme != nil {
				if scope := hosting.ScopeFrom(r.Context()); scope == nil {
					if _, warned := defaultMissingScopeWarned.LoadOrStore(scheme.Name, struct{}{}); !warned {
						logWarn(logger, "default authentication skipped", scheme.Name,
							errors.New("request has no service scope"))
					}
				} else if handlers, ok := godi.Get[auth.HandlerProvider](scope); !ok || handlers == nil {
					if _, warned := defaultMissingHandlersWarned.LoadOrStore(scheme.Name, struct{}{}); !warned {
						logWarn(logger, "default authentication skipped", scheme.Name,
							errors.New("request scope has no auth.HandlerProvider"))
					}
				} else {
					handler, err := handlers.GetHandler(r, w, scheme.Name)
					switch {
					case err != nil:
						if errors.Is(err, ErrHandlerNotRegistered) {
							if _, warned := defaultNotRegisteredWarned.LoadOrStore(scheme.Name, struct{}{}); warned {
								break
							}
						}
						logWarn(logger, "authentication handler resolution failed", scheme.Name, err)
					case handler != nil:
						result, err := handler.Authenticate()
						switch {
						case err != nil:
							logWarn(logger, "authentication failed for the default scheme", scheme.Name, err)
						case result != nil && !result.None:
							r = r.WithContext(ContextWithResult(r.Context(), result))
							// Scoped services read the request through the
							// accessor, so publish the authenticated request
							// there too.
							if httpAccessor, ok := godi.Get[accessor.HttpContextAccessor](scope); ok && httpAccessor != nil {
								httpAccessor.SetRequest(r)
							}
						}
					}
				}
			} else if !defaultUnregisteredWarned.Load() {
				if reporter, ok := provider.(unregisteredDefaultReporter); ok {
					if name := reporter.UnregisteredDefaultAuthenticateScheme(); name != "" &&
						defaultUnregisteredWarned.CompareAndSwap(false, true) {
						logWarn(logger, "default authentication skipped", name,
							errors.New("configured default authentication scheme is not registered"))
					}
				}
			}
			// Request-handler schemes claim their own callback paths — an
			// external identity provider return leg, for instance. After the
			// default authenticate pass above, they are enumerated and driven
			// when one owns the current request; a handled request has already
			// written its own response, so the pipeline short-circuits here
			// and never descends. A resolution or contract failure means no
			// scheme owns the request, so it falls through to the downstream
			// pipeline; a processing failure — a leg that owns the request but
			// cannot complete it — terminates the request with a definite
			// failure response so it never falls through to a bare 404.
			// A missing request scope or HandlerProvider, a registered scheme
			// with no keyed handler, and a resolved handler missing the
			// auth.RequestHandler contract, also pass through; each is warned
			// once per middleware instance (the missing-handler and contract
			// warnings once per scheme) rather than on every request. Any
			// other resolution failure is warned on every request.
			if schemes, err := provider.GetRequestHandlerSchemes(); err != nil {
				logWarn(logger, "request-handler scheme enumeration failed", "", err)
			} else if len(schemes) > 0 {
				if scope := hosting.ScopeFrom(r.Context()); scope == nil {
					missingScopeOnce.Do(func() {
						logWarn(logger, "request-handler dispatch skipped", "",
							errors.New("request has no service scope"))
					})
				} else if handlers, ok := godi.Get[auth.HandlerProvider](scope); !ok || handlers == nil {
					missingHandlersOnce.Do(func() {
						logWarn(logger, "request-handler dispatch skipped", "",
							errors.New("request scope has no auth.HandlerProvider"))
					})
				} else {
					for _, scheme := range schemes {
						handler, err := handlers.GetHandler(r, w, scheme.Name)
						if err != nil {
							if errors.Is(err, ErrHandlerNotRegistered) {
								if _, warned := notRegisteredWarned.LoadOrStore(scheme.Name, struct{}{}); warned {
									continue
								}
							}
							logWarn(logger, "request-handler resolution failed", scheme.Name, err)
							continue
						}
						if handler == nil {
							continue
						}
						requestHandler, ok := handler.(auth.RequestHandler)
						if !ok {
							if _, warned := contractWarned.LoadOrStore(scheme.Name, struct{}{}); !warned {
								logWarn(logger, "request-handler contract not implemented", scheme.Name,
									fmt.Errorf("handler type %T does not implement auth.RequestHandler", handler))
							}
							continue
						}
						if !requestHandler.ShouldHandleRequest() {
							continue
						}
						handled, err := requestHandler.HandleRequest()
						if err != nil {
							logWarn(logger, "request-handler processing failed", scheme.Name, err)
						}
						// A handled leg wrote its own response, so it
						// short-circuits regardless of any post-write error
						// and must not be written over. An unhandled leg
						// that errored owns the request but could not
						// complete it, so it terminates with a definite
						// failure response rather than falling through.
						if handled {
							return
						}
						if err != nil {
							writeExternalFailure(w, r, failurePath)
							return
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// writeExternalFailure produces the terminal response for a failed external
// login leg. With a configured failure path it redirects there carrying a
// neutral error code for the consumer to render; without one it writes a 500
// with a stable, generic body. The underlying error detail stays in the log
// and never reaches the response, so a token-exchange or correlation failure
// does not leak internals to the caller.
func writeExternalFailure(w http.ResponseWriter, r *http.Request, failurePath string) {
	if failurePath != "" {
		http.Redirect(w, r, utils.AddQuery(failurePath, "error", auth.ExternalLoginFailedError), ExternalRedirectStatusCode(r.Context()))
		return
	}
	http.Error(w, "External login failed.", http.StatusInternalServerError)
}

// logWarn records a middleware diagnostic. Most failures do not fail the
// request — the request proceeds anonymously or falls through — so the log
// entry is the only signal; a failed request-handler leg is the exception and
// is turned into a definite failure response by the caller.
func logWarn(logger *slog.Logger, message, scheme string, err error) {
	if logger != nil {
		logger.Warn(message, slog.String("scheme", scheme), slog.Any("error", err))
	}
}

// NewUnsupportedHandler builds the fallback handler for a scheme that has no
// handler of its own, such as the cookie schemes when the host has not
// supplied one. It authenticates to no result and rejects challenge and
// forbid; it does not implement sign-in or sign-out, so Service.SignIn and
// Service.SignOut report them as unsupported.
func NewUnsupportedHandler() auth.Handler {
	return &unsupportedHandler{}
}

type unsupportedHandler struct {
	scheme *auth.Scheme
}

func (h *unsupportedHandler) Initialize(request *http.Request, response http.ResponseWriter, scheme *auth.Scheme) error {
	h.scheme = scheme
	return nil
}

func (h *unsupportedHandler) Authenticate() (*auth.Result, error) { return auth.NoResult(), nil }
func (h *unsupportedHandler) Challenge(*auth.Properties) error {
	return fmt.Errorf("challenge is unsupported")
}
func (h *unsupportedHandler) Forbid(*auth.Properties) error {
	return fmt.Errorf("forbid is unsupported")
}
