// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"net/http"
	"strings"
)

// MethodNotAllowedResult answers 405 Method Not Allowed with an empty body and
// the Allow header RFC 9110 §15.5.6 requires, naming the methods the endpoint
// serves.
type MethodNotAllowedResult struct {
	// Allowed lists the methods the endpoint serves, in the order they are
	// written to the Allow header.
	Allowed []string
}

// NewMethodNotAllowedResult builds a 405 result whose Allow header lists the
// given methods joined by ", ".
func NewMethodNotAllowedResult(allowed ...string) *MethodNotAllowedResult {
	return &MethodNotAllowedResult{Allowed: allowed}
}

func (r *MethodNotAllowedResult) Execute(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Allow", strings.Join(r.Allowed, ", "))
	w.WriteHeader(http.StatusMethodNotAllowed)

	return nil
}
