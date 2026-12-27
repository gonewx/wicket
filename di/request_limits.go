// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"

	"github.com/gonewx/wicket/hosting"
)

// The limits of SetMaxFormBodySize. The lower one leaves room for two JWTs of
// the default length limit of 51200 bytes each; net/http reads no form larger
// than the upper one.
const (
	minMaxFormBodySize = 128 << 10
	maxMaxFormBodySize = 10 << 20
)

// SetMaxFormBodySize sets the size in bytes of the largest form the endpoints
// read. A larger one is answered with status 413 before the client is
// authenticated. Without a call it is hosting.DefaultMaxFormBodyBytes. It
// panics for a size below 128 KiB or above 10 MiB, and after Freeze. Raise it
// together with WicketOptions.InputLengthRestrictions.Jwt when request objects
// are to come close to it. Dynamic client registration reads JSON and has a
// limit of its own.
func (c *ServerConfig) SetMaxFormBodySize(bytes int64) {
	c.mustBeMutable("SetMaxFormBodySize")
	if bytes < minMaxFormBodySize || bytes > maxMaxFormBodySize {
		panic(fmt.Sprintf("SetMaxFormBodySize: %d is not between %d and %d", bytes, minMaxFormBodySize, maxMaxFormBodySize))
	}
	c.requestLimits = hosting.RequestLimits{MaxFormBodyBytes: bytes}
}
