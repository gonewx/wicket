// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"crypto"
	"log/slog"
	"net/http"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

// issuerKeys fetches the keys of the issuer and keeps them current until ctx ends.
func issuerKeys(ctx context.Context, jwksURL string) (jwk.Set, error) {
	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, err
	}
	// Register waits for the first download; do not let it wait forever.
	registerCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = cache.Register(registerCtx, jwksURL,
		jwk.WithMinInterval(5*time.Minute), jwk.WithMaxInterval(time.Hour))
	if err != nil {
		return nil, err
	}
	return cache.CachedSet(jwksURL)
}

func bearerOptions(issuer, audience string, keys jwk.Set) optspkg.OptionsMonitor[*jwt.Options] {
	configure := func(o *jwt.Options) error {
		o.Audience = audience
		o.IncludeBearerChallenge = true
		o.TokenValidationParameters.ValidIssuer = issuer
		o.TokenValidationParameters.Keys = keys
		o.TokenValidationParameters.RequireExpirationTime = true
		return nil
	}
	return optspkg.NewOptionsMonitor(optspkg.NewOptionsFactory(
		[]optspkg.ConfigureOptions[*jwt.Options]{
			optspkg.NewConfigureNameOptions(wicket.JwtBearerAuthenticationScheme, configure),
		}, nil, nil))
}

func requireBearer(options optspkg.OptionsMonitor[*jwt.Options], logger *slog.Logger, next http.Handler) http.Handler {
	scheme := auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := jwt.NewHandler(options, logger, svcimpl.SystemClock{})
		if err := handler.Initialize(r, w, scheme); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		result, err := handler.Authenticate()
		if err != nil || result == nil || !result.Succeeded() {
			if err := handler.Challenge(nil); err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ownKeys holds the public key of the signing credential of this process.
func ownKeys(public crypto.PublicKey, keyID string, algorithm jwa.SignatureAlgorithm) (jwk.Set, error) {
	key, err := jwk.Import(public)
	if err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyIDKey, keyID); err != nil {
		return nil, err
	}
	if err := key.Set(jwk.AlgorithmKey, algorithm); err != nil {
		return nil, err
	}
	keys := jwk.NewSet()
	return keys, keys.AddKey(key)
}

func useBearerOptions(cfg *di.ServerConfig, options optspkg.OptionsMonitor[*jwt.Options]) {
	cfg.SetAuthenticationHandlerProvider(wicket.JwtBearerAuthenticationScheme, func(p godi.Provider) auth.Handler {
		return jwt.NewHandler(
			options,
			godi.GetRequired[*slog.Logger](p),
			godi.GetRequired[services.SystemClock](p),
		)
	})
}
