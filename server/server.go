// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	config_options "github.com/gonewx/wicket/config/options"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	dynamicschemes "github.com/gonewx/wicket/hosting/dynamic/schemes"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
)

func DefaultLogger() *slog.Logger {

	opts := slog.HandlerOptions{
		AddSource: true,
		Level:     slog.LevelDebug,
	}

	return slog.New(slog.NewJSONHandler(os.Stdout, &opts))
}

type Server struct {
	Logger   *slog.Logger
	provider godi.Provider
}

func WithLogger(logger *slog.Logger) wicket.Option[Server] {
	return func(s *Server) {
		s.Logger = logger
	}
}

// DefaultServer builds the server over the given provider. Without WithLogger,
// s.Logger is the provider's *slog.Logger; in the wicket container that is
// the core logger, which follows ServerConfig.SetLogger even when it is called
// after DefaultServer. Only when the provider resolves no *slog.Logger does
// s.Logger fall back to DefaultLogger(). WithLogger takes precedence over both.
//
// From: IdentityServer4/src/IdentityServer/Configuration/IdentityServerApplicationBuilderExtensions.cs
func DefaultServer(p godi.Provider, opts ...wicket.Option[Server]) (*Server, error) {
	if p == nil {
		return nil, fmt.Errorf("wicket provider is required")
	}

	s := &Server{provider: p}
	for _, opt := range opts {
		opt(s)
	}

	if s.Logger == nil {
		if logger, ok := godi.Get[*slog.Logger](p); ok && logger != nil {
			s.Logger = logger
		} else {
			s.Logger = DefaultLogger()
		}
	}

	return s, nil
}

// UseWicket returns the middleware that serves the protocol endpoints and
// passes every other request on. It opens the request scope itself unless the
// host already did with hosting.ScopeMiddleware, so next can always resolve
// services from hosting.ScopeFrom(r.Context()).
//
// It panics when the startup configuration is unusable, in particular when the
// provider is a di.Root whose ServerConfig is not frozen: the checks Freeze
// makes would otherwise be skipped silently.
func (s *Server) UseWicket() func(http.Handler) http.Handler {
	if root, ok := s.provider.(interface{ ConfigurationFrozen() bool }); ok && !root.ConfigurationFrozen() {
		panic("server: UseWicket called before ServerConfig.Freeze; the startup checks have not run")
	}
	s.Validate()

	opts := godi.GetRequired[*config_options.WicketOptions](s.provider)
	dynamicProviders := opts.DynamicProviders

	schemeAuthMiddleware := dynamicschemes.UseSchemeAuthMiddleware(s.Logger, dynamicProviders)

	schemeProvider := godi.GetRequired[auth.SchemeProvider](s.provider)
	authOptions, err := godi.GetRequired[optspkg.Options[*auth.Options]](s.provider).Value()
	if err != nil {
		panic(fmt.Errorf("resolve auth options for middleware: %w", err))
	}
	authCoreMiddleware := authcore.Middleware(schemeProvider, s.Logger, authOptions.ExternalFailurePath)

	// AD-10: startup assembly resolves endpoint routing from the injected Provider,
	// matching dotnet app.ApplicationServices.
	router := godi.GetRequired[hosting.EndpointRouter](s.provider)

	wicketMiddleware := hosting.NewMiddleware(
		s.Logger,
		router,
	)

	openScope := hosting.ScopeMiddleware(s.provider)

	return func(next http.Handler) http.Handler {
		scoped := schemeAuthMiddleware(
			authCoreMiddleware(
				wicketMiddleware.Use(next),
			),
		)
		unscoped := openScope(scoped)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hosting.ScopeFrom(r.Context()) == nil {
				unscoped.ServeHTTP(w, r)
				return
			}
			scoped.ServeHTTP(w, r)
		})
	}
}

func (s *Server) Validate() {
	logger := s.Logger

	logger.Info("Starting wicket authorization server version {version} ({netversion})")

	// Validation dependencies are resolved from the injected provider.
	// AD-10: startup assembly resolves validation dependencies from the injected
	// Provider, matching dotnet app.ApplicationServices.
	opts := godi.GetRequired[*config_options.WicketOptions](s.provider)

	persistedGrantStore := s.TestService(
		s.provider,
		resolveService[storage.PersistedGrantStore],
		logger,
		"No storage mechanism for grants specified. Use the 'AddInMemoryPersistedGrants' extension method to register a development version.",
		true,
	).(storage.PersistedGrantStore)

	s.TestService(
		s.provider,
		resolveService[storage.ClientStore],
		logger,
		"No storage mechanism for clients specified. Use the 'AddInMemoryClients' extension method to register a development version.",
		true,
	)

	if _, ok := persistedGrantStore.(*storage_memory.MemoryPersistedGrantStore); ok {
		logger.Info("You are using the in-memory version of the persisted grant store. This will store consent decisions, authorization codes, refresh and reference tokens in memory only. If you are using any of those features in production, you want to switch to a different store implementation.")
	}

	s.ValidateOptions(opts, logger)

	return
}

func (s *Server) ValidateSchemes(logger *slog.Logger) error {
	schemes := godi.GetRequired[auth.SchemeProvider](s.provider)

	authenticateScheme := schemes.GetDefaultAuthenticateScheme()

	if authenticateScheme == nil {
		// A provider that can report it names a default that is configured but
		// known not to be registered; in every other case the general message
		// is logged.
		if reporter, ok := schemes.(interface {
			UnregisteredDefaultAuthenticateScheme() string
		}); ok {
			if name := reporter.UnregisteredDefaultAuthenticateScheme(); name != "" {
				logger.Warn("The default authentication scheme is configured but not registered. Registering it or configuring a default authentication scheme that is registered is required.", slog.String("scheme", name))

				return nil
			}
		}

		logger.Warn("No authentication scheme has been set. Configuring a default authentication scheme that is registered is required.")

		return nil
	}

	// TODO:
	// var authenticationScheme *auth.Scheme

	// if opts.Authentication.CookieAuthenticationScheme != "" {
	// 	authenticationScheme = schemes.GetScheme(opts.Authentication.CookieAuthenticationScheme)
	// 	logger.Infof("Using explicitly configured authentication scheme", slog.String("scheme", opts.Authentication.CookieAuthenticationScheme))
	// } else {
	// 	authenticationScheme = schemes.GetDefaultAuthenticateScheme()
	// 	logger.Infof("Using the default authentication scheme", slog.String("scheme", opts.Authentication.CookieAuthenticationScheme))
	// }

	if authenticateScheme != nil {
		logger.Debug("Using as default scheme for authentication", slog.String("scheme", authenticateScheme.Name))
	}
	if scheme := schemes.GetDefaultSignInScheme(); scheme != nil {
		logger.Debug("Using as default scheme for sign-in", slog.String("scheme", scheme.Name))
	}
	if scheme := schemes.GetDefaultSignOutScheme(); scheme != nil {
		logger.Debug("Using as default scheme for sign-out", slog.String("scheme", scheme.Name))
	}
	if scheme := schemes.GetDefaultChallengeScheme(); scheme != nil {
		logger.Debug("Using as default scheme for challenge", slog.String("scheme", scheme.Name))
	}
	if scheme := schemes.GetDefaultForbidScheme(); scheme != nil {
		logger.Debug("Using as default scheme for forbid", slog.String("scheme", scheme.Name))
	}

	return nil
}

func (s *Server) ValidateOptions(opts *config_options.WicketOptions, logger *slog.Logger) {
	if strings.TrimSpace(opts.IssuerUri) != "" {
		logger.Debug("Custom IssuerUri set to", slog.String("uri", opts.IssuerUri))
	}

	if strings.TrimSpace(opts.UserInteraction.LogoutIdParameter) == "" {
		panic("LogoutIdParameter is not configured")
	}

	if strings.TrimSpace(opts.UserInteraction.ErrorUrl) == "" {
		panic("ErrorUrl is not configured")
	}

	if strings.TrimSpace(opts.UserInteraction.ErrorIdParameter) == "" {
		panic("ErrorIdParameter is not configured")
	}

	if strings.TrimSpace(opts.UserInteraction.ConsentUrl) == "" {
		panic("ConsentUrl is not configured")
	}

	if strings.TrimSpace(opts.UserInteraction.ConsentReturnUrlParameter) == "" {
		panic("ConsentReturnUrlParameter is not configured")
	}

	if strings.TrimSpace(opts.UserInteraction.CustomRedirectReturnUrlParameter) == "" {
		panic("CustomRedirectReturnUrlParameter is not configured")
	}

	if strings.TrimSpace(opts.Authentication.CheckSessionCookieName) == "" {
		panic("CheckSessionCookieName is not configured")
	}

	if strings.TrimSpace(opts.Cors.CorsPolicyName) == "" {
		panic("CorsPolicyName is not configured")
	}
}

type serviceResolver func(godi.Provider) any

func resolveService[T any](p godi.Provider) any {
	service, ok := godi.Get[T](p)
	if !ok {
		return nil
	}
	return service
}

func (s *Server) TestService(p godi.Provider, resolve serviceResolver, logger *slog.Logger, message string, doThrow bool) any {
	service := resolve(p)
	if service != nil {
		return service
	}

	if message == "" {
		message = "Required service is not registered. Aborting startup"
	}
	logger.Error(message)

	if doThrow {
		panic(message)
	}

	return nil
}
