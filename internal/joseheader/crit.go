// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package joseheader checks the headers of signed tokens.
package joseheader

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// HasCrit reports whether the protected header of a JWS in the compact
// serialization has a member named crit, whatever its value and however often.
//
// crit names extensions the recipient has to understand (RFC 7515 section
// 4.1.11). A recipient that supports none refuses every token with it. The
// header is read as JSON because a parser may take crit with the value null for
// a missing one. Names are case-sensitive.
func HasCrit(token string) (bool, error) {
	encoded, _, _ := strings.Cut(token, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return false, err
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &header); err != nil {
		return false, err
	}
	if header == nil {
		return false, errors.New("joseheader: the header is not a JSON object")
	}
	_, present := header["crit"]
	return present, nil
}
