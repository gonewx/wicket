// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"errors"
	"log/slog"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/storeerr"
)

// resourceStoreFailureMessage is the message of the Error record written when
// a ResourceValidator call fails for a reason other than a protocol rejection,
// or when the token request validator's lookup of the client's default scopes
// in the resource store fails.
const resourceStoreFailureMessage = "Resource store failed while validating requested resources"

// resourceValidationProtocolError triages an error returned by
// ResourceValidator.ValidateRequestedResources. Only the invalid_target and
// invalid_scope sentinels of package wicket (authorize or token family,
// possibly wrapped) reject the request: for them it returns the bare
// invalidTarget or invalidScope sentinel of the calling endpoint, so no
// wrapping text reaches the client. For any other error it returns nil: the
// error is a resource store failure.
func resourceValidationProtocolError(err, invalidTarget, invalidScope error) error {
	switch {
	case errors.Is(err, wicket.AuthorizeErrorsInvalidTarget), errors.Is(err, wicket.TokenErrorsInvalidTarget):
		return invalidTarget
	case errors.Is(err, wicket.AuthorizeErrorsInvalidScope), errors.Is(err, wicket.TokenErrorsInvalidScope):
		return invalidScope
	default:
		return nil
	}
}

// logResourceStoreFailure records a resource store failure with the client
// id and the Go type of the error under errorType only (DW-614): neither the
// error text nor anything of the request is logged. A nil logger records
// nothing.
func logResourceStoreFailure(logger *slog.Logger, clientId string, err error) {
	if logger == nil {
		return
	}
	logger.Error(resourceStoreFailureMessage, slog.String("clientId", clientId), storeerr.Attr(err))
}

// resourceStoreFailure marks a resource store failure returned by a helper
// whose other errors are protocol rejections, so its caller can answer it as
// an infrastructure failure. It has already been logged. Through Unwrap the
// wrapped error may itself match a protocol sentinel, so callers must check
// isResourceStoreFailure before matching sentinels.
//
// Its text never repeats the wrapped error's: when the chain holds an error
// redacted by storeerr (possibly wrapped further, by a ResourceValidator a
// host supplied), the text is that error's; any other error is reduced to its
// Go type.
type resourceStoreFailure struct{ err error }

func (e *resourceStoreFailure) Error() string {
	var op *storeerr.OpError
	if errors.As(e.err, &op) {
		return op.Error()
	}
	var fixed *storeerr.FixedError
	if errors.As(e.err, &fixed) {
		return fixed.Error()
	}
	return "resource store: " + storeerr.Type(e.err)
}

func (e *resourceStoreFailure) Unwrap() error { return e.err }

// isResourceStoreFailure reports whether err is, or wraps, a resourceStoreFailure.
func isResourceStoreFailure(err error) bool {
	var failure *resourceStoreFailure
	return errors.As(err, &failure)
}
