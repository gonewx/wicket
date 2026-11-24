// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/json"
	"fmt"

	"github.com/gonewx/wicket"
)

// normalizeConfirmation rewrites the cnf member of an introspection response
// into the JSON object a resource server expects. A non-nil map[string]any is
// kept as is. A non-nil map[string]string is copied into a new map[string]any;
// the caller's map is not modified. A string or raw JSON bytes ([]byte or
// json.RawMessage) holding the JSON text of an object become that object. Any
// other text (broken, null, an array, a scalar, a plain string, empty), a nil
// map and any other Go type (nil, a slice, a number, a bool, ...) is dropped
// and a warning naming only the Go type is logged.
func (g *IntrospectionResponseGenerator) normalizeConfirmation(response map[string]any) {
	value, ok := response[wicket.JwtClaimTypesConfirmation]
	if !ok {
		return
	}
	switch cnf := value.(type) {
	case map[string]any:
		if cnf == nil {
			g.dropConfirmation(response, value)
		}
	case map[string]string:
		if cnf == nil {
			g.dropConfirmation(response, value)
			return
		}
		confirmation := make(map[string]any, len(cnf))
		for key, member := range cnf {
			confirmation[key] = member
		}
		response[wicket.JwtClaimTypesConfirmation] = confirmation
	case string:
		g.replaceOrDropConfirmation(response, []byte(cnf), value)
	case []byte:
		g.replaceOrDropConfirmation(response, cnf, value)
	case json.RawMessage:
		g.replaceOrDropConfirmation(response, cnf, value)
	default:
		g.dropConfirmation(response, value)
	}
}

func (g *IntrospectionResponseGenerator) replaceOrDropConfirmation(response map[string]any, data []byte, value any) {
	if confirmation, ok := decodeConfirmationObject(data); ok {
		response[wicket.JwtClaimTypesConfirmation] = confirmation
		return
	}
	g.dropConfirmation(response, value)
}

func (g *IntrospectionResponseGenerator) dropConfirmation(response map[string]any, value any) {
	delete(response, wicket.JwtClaimTypesConfirmation)
	g.logger.Warn("Introspection response omits a cnf claim that is not a JSON object",
		"type", fmt.Sprintf("%T", value))
}

func decodeConfirmationObject(data []byte) (map[string]any, bool) {
	var confirmation map[string]any
	if err := json.Unmarshal(data, &confirmation); err != nil || confirmation == nil {
		return nil, false
	}
	return confirmation, true
}
