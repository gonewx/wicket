// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/json"
	"fmt"

	"github.com/gonewx/wicket"
)

// normalizeConfirmation rewrites the cnf member of an introspection response
// into the JSON object a resource server expects. A string holding the JSON
// text of an object becomes that object; other strings are left unchanged.
// Raw JSON bytes ([]byte or json.RawMessage) holding an object become that
// object; any other bytes (broken, null, an array, a scalar, empty) cannot
// be returned as a confirmation, so the member is dropped and a warning
// naming only the Go type is logged.
func (g *IntrospectionResponseGenerator) normalizeConfirmation(response map[string]any) {
	value, ok := response[wicket.JwtClaimTypesConfirmation]
	if !ok {
		return
	}
	switch cnf := value.(type) {
	case string:
		if confirmation, ok := decodeConfirmationObject([]byte(cnf)); ok {
			response[wicket.JwtClaimTypesConfirmation] = confirmation
		}
	case []byte:
		g.replaceOrDropConfirmation(response, cnf, value)
	case json.RawMessage:
		g.replaceOrDropConfirmation(response, cnf, value)
	}
}

func (g *IntrospectionResponseGenerator) replaceOrDropConfirmation(response map[string]any, data []byte, value any) {
	if confirmation, ok := decodeConfirmationObject(data); ok {
		response[wicket.JwtClaimTypesConfirmation] = confirmation
		return
	}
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
