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
	"log/slog"

	"github.com/gonewx/wicket/internal/storeerr"
)

// Error reports a failed refresh token store call. Its text is fixed, while
// the store's own error stays reachable through errors.Is and errors.As.
type Error = storeerr.FixedError

// Failure logs the failed store call redacted, already redacted by
// storeerr.Fixed where the store was called, at error level on logger, with
// only the client id when known, its category and the Go type of the store's
// own error, and returns redacted. Neither the handle nor the store's error
// text is logged. A nil logger records nothing.
func Failure(logger *slog.Logger, redacted error, category string, clientId string) error {
	if logger != nil {
		attributes := make([]any, 0, 3)
		if clientId != "" {
			attributes = append(attributes, slog.String("clientId", clientId))
		}
		attributes = append(attributes,
			slog.String("category", category),
			storeerr.Attr(redacted),
		)
		logger.Error("Refresh token store failed", attributes...)
	}
	return redacted
}
