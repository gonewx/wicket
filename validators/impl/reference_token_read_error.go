// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

// referenceTokenReadError reports a failed reference token read. Its text is
// fixed, so neither the store's error text nor the handle it may name reaches
// a log or response, while the store's own error stays reachable through
// errors.Is and errors.As.
type referenceTokenReadError struct {
	cause error
}

func (e *referenceTokenReadError) Error() string {
	return "validate access token: reference token store read failed"
}

func (e *referenceTokenReadError) Unwrap() error { return e.cause }
