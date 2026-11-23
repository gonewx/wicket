// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package refreshstore holds the redaction of a failed refresh token store
// call shared by the refresh token service, the revocation endpoint and its
// response generator. A refresh token handle is a credential and a store may
// echo the key it was given, or its connection details, in its own error, so
// a failed call is reported behind a fixed text and recorded server side
// with neither the handle nor the store's error text.
package refreshstore

import (
	"fmt"
	"log/slog"
)

// Error reports a failed refresh token store call. Its text is fixed, while
// the store's own error stays reachable through errors.Is and errors.As.
type Error struct {
	message string
	cause   error
}

func (e *Error) Error() string { return e.message }

func (e *Error) Unwrap() error { return e.cause }

// Failure logs the failed store call err at error level on logger, with only
// the client id when known, its category and the Go type of err, and returns
// it behind the fixed message. Neither the handle nor the store's error text
// is logged. A nil logger records nothing.
func Failure(logger *slog.Logger, err error, message string, category string, clientId string) error {
	if logger != nil {
		attributes := make([]any, 0, 3)
		if clientId != "" {
			attributes = append(attributes, slog.String("clientId", clientId))
		}
		attributes = append(attributes,
			slog.String("category", category),
			slog.String("errorType", fmt.Sprintf("%T", err)),
		)
		logger.Error("Refresh token store failed", attributes...)
	}
	return &Error{message: message, cause: err}
}
