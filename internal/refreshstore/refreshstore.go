// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package refreshstore holds the record of a failed refresh token store call
// shared by the refresh token service, the revocation endpoint and its
// response generator. A refresh token handle is a credential and a store may
// echo the key it was given, or its connection details, in its own error, so
// a failed call is redacted where the store is called, behind a fixed text
// (storeerr.Fixed), and recorded server side with neither the handle nor the
// store's error text.
package refreshstore

import (
	"context"
	"log/slog"

	"github.com/gonewx/wicket/internal/storeerr"
)

// Error reports a failed refresh token store call. Its text is fixed, while
// the store's own error stays reachable through errors.Is and errors.As.
type Error = storeerr.FixedError

// Failure logs the store call that failed for the request of ctx, redacted by
// storeerr.Fixed where the store was called, on logger at the level of
// storeerr.Level, with only the client id when known, its category, the Go
// type of the store's own error and the time since the request began, and
// returns redacted. Neither the handle nor the store's error text is logged. A
// nil logger records nothing.
func Failure(ctx context.Context, logger *slog.Logger, redacted error, category string, clientId string) error {
	if logger != nil {
		attributes := make([]any, 0, 4)
		if clientId != "" {
			attributes = append(attributes, slog.String("clientId", clientId))
		}
		attributes = append(attributes,
			slog.String("category", category),
			storeerr.Attr(redacted),
			storeerr.Elapsed(ctx),
		)
		logger.Log(ctx, storeerr.Level(ctx, redacted), "Refresh token store failed", attributes...)
	}
	return redacted
}
