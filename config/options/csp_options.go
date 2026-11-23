// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package options

import "github.com/gonewx/wicket"

// CspOptions Options for Content Security Policy
//
// Construct CspOptions with NewCspOptions (or through NewWicketOptions, which
// uses it); do not rely on the zero value or a literal such as &CspOptions{}.
// The zero value's Level is wicket.CspLevelOne, the zero value of
// wicket.CspLevel, under which the script-src and style-src directives of the
// pages wicket renders gain 'unsafe-inline' ahead of their hash sources
// (the directives are emitted only when a hash source is present); its
// AddDeprecatedHeader is false, so no X-Content-Security-Policy header is sent.
// A nil *CspOptions is treated as Level 2 (no 'unsafe-inline') and does send
// X-Content-Security-Policy.
type CspOptions struct {
	Level               wicket.CspLevel
	AddDeprecatedHeader bool
}

// NewCspOptions returns the default CSP options: Level wicket.CspLevelTwo, so
// no 'unsafe-inline' is added, and AddDeprecatedHeader true, so the
// X-Content-Security-Policy header is sent alongside Content-Security-Policy.
func NewCspOptions() *CspOptions {
	return &CspOptions{
		Level:               wicket.CspLevelTwo,
		AddDeprecatedHeader: true,
	}
}
