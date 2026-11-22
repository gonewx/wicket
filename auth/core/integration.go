// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
)

type featureContextKey struct{}

func ContextWithFeature(ctx context.Context, feature auth.Feature) context.Context {
	return context.WithValue(ctx, featureContextKey{}, feature)
}

func FeatureFrom(ctx context.Context) auth.Feature {
	if f, ok := ctx.Value(featureContextKey{}).(auth.Feature); ok {
		return f
	}
	return nil
}

func service(ctx context.Context) (auth.Service, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context is nil")
	}
	scope := hosting.ScopeFrom(ctx)
	if scope == nil {
		return nil, fmt.Errorf("no request scope in context")
	}
	svc, ok := godi.Get[auth.Service](scope)
	if !ok || svc == nil {
		return nil, fmt.Errorf("auth service not available in request scope")
	}
	return svc, nil
}

// ExternalRedirectStatusCode returns the status code for a browser redirect the
// auth package issues on the host side of an external login. It resolves
// auth.Options from the request scope and returns 303 See Other when
// UseSeeOtherRedirects is set; in every other case — no context, no request
// scope, options not registered, or options resolution failing — it falls back
// to 302 Found without reporting an error.
func ExternalRedirectStatusCode(ctx context.Context) int {
	if ctx == nil {
		return http.StatusFound
	}
	scope := hosting.ScopeFrom(ctx)
	if scope == nil {
		return http.StatusFound
	}
	opts, ok := godi.Get[optspkg.Options[*auth.Options]](scope)
	if !ok || opts == nil {
		return http.StatusFound
	}
	value, err := opts.Value()
	if err != nil || value == nil || !value.UseSeeOtherRedirects {
		return http.StatusFound
	}
	return http.StatusSeeOther
}
