// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package trustedproxy

import (
	"context"

	config_options "github.com/gonewx/wicket/config/options"
)

type optionsKey struct{}

// WithOptions returns a copy of ctx carrying proxy, the trusted proxy
// options FromContext reports for the request.
func WithOptions(ctx context.Context, proxy *config_options.TrustedProxyOptions) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, optionsKey{}, proxy)
}

// FromContext returns the trusted proxy options stored by WithOptions, or nil
// when ctx is nil or carries none.
func FromContext(ctx context.Context) *config_options.TrustedProxyOptions {
	if ctx == nil {
		return nil
	}
	proxy, _ := ctx.Value(optionsKey{}).(*config_options.TrustedProxyOptions)
	return proxy
}
